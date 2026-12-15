using AegisX.Models;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace AegisX.Services;

public sealed record PolicyEvaluationResult(
    bool RequiresPrompt,
    TelemetryDecision Decision,
    string TriggeredRule,
    string ArgumentLabel);

public sealed record DashboardKpis(
    int GuardedFolders,
    int ActiveGuardedProjects,
    int ActiveAgents,
    int Allowed24h,
    int Blocked24h);

public sealed record DpiMetrics(
    double ScaleRatio,
    int EffectiveLogicalWidth,
    int EffectiveLogicalHeight,
    double RootFontSizePx,
    bool IsOptimalFor4K);

public static class PolicyEngine
{
    private const int MaxGlobRegexCacheEntries = 512;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
    private static readonly ConcurrentDictionary<string, Regex> GlobRegexCache = new(StringComparer.OrdinalIgnoreCase);

    public static readonly IReadOnlyList<DisplayProfile> DisplayProfiles =
    [
        new("1080p", "1920 × 1080 (FHD)", 1920, 1080, 100),
        new("1440p", "2560 × 1440 (QHD)", 2560, 1440, 125),
        new("4k", "3840 × 2160 (4K UHD)", 3840, 2160, 200),
        new("5k", "5120 × 2880 (5K Studio)", 5120, 2880, 250)
    ];

    public static string NormalizeWindowsPath(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) return string.Empty;
        return input.Trim().Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();
    }

    public static bool IsPathInsideWorkspace(string workspaceRoot, string targetArg)
    {
        var trimmed = (targetArg ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed)) return true;

        var normalizedSeparators = trimmed.Replace('/', '\\');
        if (normalizedSeparators.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            normalizedSeparators.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return false;
        }

        // Reject NTFS Alternate Data Streams (e.g. file.txt:stream)
        int colonIdx = normalizedSeparators.IndexOf(':');
        if (colonIdx >= 0 && (colonIdx != 1 || normalizedSeparators.IndexOf(':', 2) >= 0))
            return false;

        var segments = normalizedSeparators.Split('\\');
        if (segments.Any(seg => seg == ".."))
            return false;

        bool isAbsoluteWindows =
            (normalizedSeparators.Length >= 3 &&
             char.IsLetter(normalizedSeparators[0]) &&
             normalizedSeparators[1] == ':' &&
             normalizedSeparators[2] == '\\') ||
            normalizedSeparators.StartsWith("\\\\", StringComparison.Ordinal);

        if (!isAbsoluteWindows)
            return true;

        var rootNorm = NormalizeWindowsPath(workspaceRoot);
        var targetNorm = NormalizeWindowsPath(normalizedSeparators);

        return targetNorm == rootNorm || targetNorm.StartsWith($"{rootNorm}\\", StringComparison.Ordinal);
    }

    /// <summary>
    /// Validates a target file path against traversal/ADS rules and per-agent PathJailPatterns
    /// (falling back to workspace root containment when no custom patterns are configured).
    /// </summary>
    public static bool IsPathAllowedByJail(
        string workspaceRoot,
        IReadOnlyList<string>? pathJailPatterns,
        string targetArg)
    {
        var trimmed = (targetArg ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed)) return true;

        var normalizedSeparators = trimmed.Replace('/', '\\');
        if (normalizedSeparators.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            normalizedSeparators.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return false;
        }

        int colonIdx = normalizedSeparators.IndexOf(':');
        if (colonIdx >= 0 && (colonIdx != 1 || normalizedSeparators.IndexOf(':', 2) >= 0))
            return false;

        var segments = normalizedSeparators.Split('\\');
        if (segments.Any(seg => seg == ".."))
            return false;

        if (pathJailPatterns is null || pathJailPatterns.Count == 0)
            return IsPathInsideWorkspace(workspaceRoot, trimmed);

        string candidatePath = ResolveCandidatePath(workspaceRoot, normalizedSeparators);
        if (string.IsNullOrEmpty(candidatePath))
            return false;

        foreach (var rawPattern in pathJailPatterns)
        {
            if (string.IsNullOrWhiteSpace(rawPattern)) continue;
            if (MatchesPathGlob(workspaceRoot, rawPattern, candidatePath))
                return true;
        }

        return false;
    }

    private static string ResolveCandidatePath(string workspaceRoot, string normalizedSeparators)
    {
        bool isAbsoluteWindows =
            (normalizedSeparators.Length >= 3 &&
             char.IsLetter(normalizedSeparators[0]) &&
             normalizedSeparators[1] == ':' &&
             normalizedSeparators[2] == '\\') ||
            normalizedSeparators.StartsWith("\\\\", StringComparison.Ordinal);

        try
        {
            string combined = isAbsoluteWindows
                ? normalizedSeparators
                : Path.Combine(workspaceRoot.Trim(), normalizedSeparators);
            return NormalizeWindowsPath(Path.GetFullPath(combined));
        }
        catch
        {
            return isAbsoluteWindows
                ? NormalizeWindowsPath(normalizedSeparators)
                : NormalizeWindowsPath($"{workspaceRoot.TrimEnd('\\')}\\{normalizedSeparators}");
        }
    }

    private static bool MatchesPathGlob(string workspaceRoot, string rawPattern, string normalizedCandidate)
    {
        var pattern = rawPattern.Trim().Replace('/', '\\');
        bool isAbsolutePattern =
            (pattern.Length >= 3 && char.IsLetter(pattern[0]) && pattern[1] == ':' && pattern[2] == '\\') ||
            pattern.StartsWith("\\\\", StringComparison.Ordinal);

        if (!isAbsolutePattern)
        {
            pattern = $"{workspaceRoot.Trim().Replace('/', '\\').TrimEnd('\\')}\\{pattern.TrimStart('\\')}";
        }

        var normPattern = NormalizeWindowsPath(pattern);
        if (string.IsNullOrEmpty(normPattern)) return false;

        // Treat trailing "\**" as matching the root folder itself or anything beneath it
        if (normPattern.EndsWith(@"\**", StringComparison.Ordinal))
        {
            var baseDir = normPattern[..^3];
            if (normalizedCandidate == baseDir || normalizedCandidate.StartsWith($"{baseDir}\\", StringComparison.Ordinal))
                return true;
        }

        try
        {
            var regex = GetOrCompileGlobRegex(normPattern);
            return regex.IsMatch(normalizedCandidate);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static Regex GetOrCompileGlobRegex(string normPattern)
    {
        if (GlobRegexCache.TryGetValue(normPattern, out var cached))
        {
            return cached;
        }

        // Convert glob (** / * / ?) into an anchored regex once per pattern and cache safely.
        var regexBuilder = new System.Text.StringBuilder("^");
        for (int i = 0; i < normPattern.Length; i++)
        {
            char c = normPattern[i];
            if (c == '*')
            {
                if (i + 1 < normPattern.Length && normPattern[i + 1] == '*')
                {
                    regexBuilder.Append(".*");
                    i++;
                }
                else
                {
                    regexBuilder.Append(@"[^\\]*");
                }
            }
            else if (c == '?')
            {
                regexBuilder.Append(@"[^\\]");
            }
            else
            {
                regexBuilder.Append(Regex.Escape(c.ToString()));
            }
        }
        regexBuilder.Append('$');

        var compiled = new Regex(
            regexBuilder.ToString(),
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            RegexTimeout);

        if (GlobRegexCache.Count >= MaxGlobRegexCacheEntries)
        {
            GlobRegexCache.Clear();
        }

        return GlobRegexCache.GetOrAdd(normPattern, compiled);
    }

    public static PolicyEvaluationResult EvaluateToolCall(
        AgentConfig agent,
        string tool,
        string args,
        IReadOnlySet<string>? sessionApprovedTools = null)
    {
        if (!agent.GuardAttached)
        {
            return new PolicyEvaluationResult(
                false,
                TelemetryDecision.Allowed,
                "Guard Bypassed (Agent Guard Detached)",
                "Tool Arguments");
        }

        // 1. Shell regex check
        if (tool == "execute_command")
        {
            foreach (var pattern in agent.ShellRegexPatterns)
            {
                try
                {
                    if (Regex.IsMatch(args, pattern, RegexOptions.IgnoreCase, RegexTimeout))
                    {
                        return new PolicyEvaluationResult(
                            false,
                            TelemetryDecision.Blocked,
                            $"Shell Regex Block ({pattern})",
                            "Blocked Command Argument");
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or RegexMatchTimeoutException)
                {
                    // Skip malformed or timed-out user pattern cleanly
                }
            }
        }

        // 2. Strict path jail check
        if (tool is "read_file" or "write_file" or "delete_file")
        {
            if (!IsPathAllowedByJail(agent.WorkspacePath, agent.PathJailPatterns, args))
            {
                return new PolicyEvaluationResult(
                    false,
                    TelemetryDecision.Blocked,
                    $"Strict Path Jail (Target violates {agent.ProjectName} jail rules)",
                    "Blocked Path Argument");
            }

            bool envReadExplicitlyAllowed = agent.Permissions.Any(p =>
                string.Equals(ToolActionMapper.NormalizeTool(p.Tool), ToolActionMapper.EnvRead, StringComparison.OrdinalIgnoreCase) &&
                p.Decision == PolicyRuleDecision.Allow);

            var lower = args.ToLowerInvariant();
            if (!envReadExplicitlyAllowed &&
                (lower.EndsWith(".env", StringComparison.Ordinal) ||
                 lower.Contains("\\.env", StringComparison.Ordinal) ||
                 lower.Contains("/.env", StringComparison.Ordinal) ||
                 lower.Contains("id_rsa", StringComparison.Ordinal) ||
                 lower.Contains("id_ed25519", StringComparison.Ordinal)))
            {
                return new PolicyEvaluationResult(
                    false,
                    TelemetryDecision.Blocked,
                    "Sensitive Credential Protection (.env / SSH Key Guard)",
                    "Blocked Path Argument");
            }
        }

        // 3. Tool permission matrix
        var permission = agent.Permissions.FirstOrDefault(p => p.Tool == tool);
        var ruleDecision = permission?.Decision ?? PolicyRuleDecision.Ask;

        if (ruleDecision == PolicyRuleDecision.Block)
        {
            return new PolicyEvaluationResult(
                false,
                TelemetryDecision.Blocked,
                $"Explicit Tool Block ({tool} denied for {agent.Name})",
                "Blocked Tool Argument");
        }

        if (ruleDecision == PolicyRuleDecision.Ask)
        {
            if (sessionApprovedTools is not null && sessionApprovedTools.Contains($"{agent.Id}:{tool}"))
            {
                return new PolicyEvaluationResult(
                    false,
                    TelemetryDecision.Approved,
                    "Session Tool Approval (Allowed for current session)",
                    "Approved Tool Argument");
            }

            return new PolicyEvaluationResult(
                true,
                TelemetryDecision.Blocked,
                $"Interactive Approval Policy ({tool} requires developer confirmation)",
                "Pending Tool Argument");
        }

        return new PolicyEvaluationResult(
            false,
            TelemetryDecision.Allowed,
            $"Workspace Policy (Within {agent.WorkspacePath})",
            "Allowed Tool Argument");
    }

    public static bool MatchesTelemetryFilter(
        TelemetryCall call,
        TelemetryFilter decisionFilter,
        string query)
    {
        bool matchesDecision = decisionFilter switch
        {
            TelemetryFilter.All => true,
            TelemetryFilter.Allowed => call.Decision == TelemetryDecision.Allowed,
            TelemetryFilter.Approved => call.Decision == TelemetryDecision.Approved,
            TelemetryFilter.Blocked => call.Decision == TelemetryDecision.Blocked,
            _ => true
        };

        if (!matchesDecision) return false;

        var q = (query ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(q)) return true;

        return call.Tool.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               call.Arguments.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               call.AgentName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               call.TriggeredRule.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<TelemetryCall> FilterTelemetryCalls(
        IEnumerable<TelemetryCall> calls,
        TelemetryFilter decisionFilter,
        string query) =>
        calls.Where(call => MatchesTelemetryFilter(call, decisionFilter, query));

    public static DashboardKpis ComputeDashboardKpis(
        IReadOnlyCollection<ProjectWorkspace> workspaces,
        int activeProxyCount,
        int baseAllowed24h,
        int baseBlocked24h,
        int sessionAllowedDelta,
        int sessionBlockedDelta)
    {
        return new DashboardKpis(
            GuardedFolders: workspaces.Count,
            ActiveGuardedProjects: workspaces.Count(w => w.GuardEnabled),
            ActiveAgents: activeProxyCount,
            Allowed24h: baseAllowed24h + sessionAllowedDelta,
            Blocked24h: baseBlocked24h + sessionBlockedDelta);
    }

    public static string FormatUptime(int totalSeconds)
    {
        int clamped = Math.Max(0, totalSeconds);
        int hours = clamped / 3600;
        int minutes = (clamped % 3600) / 60;
        int seconds = clamped % 60;

        return hours > 0
            ? $"{hours}h {minutes:D2}m"
            : $"{minutes}m {seconds:D2}s";
    }

    public static DpiMetrics ComputeDpiMetrics(DisplayProfile profile, int scalePercent)
    {
        double scaleRatio = scalePercent / 100.0;
        int effectiveLogicalWidth = (int)Math.Round(profile.PhysicalWidth / scaleRatio);
        int effectiveLogicalHeight = (int)Math.Round(profile.PhysicalHeight / scaleRatio);
        double rootFontSizePx = Math.Round(16.0 * scaleRatio, 2);
        bool isOptimalFor4K = profile.PhysicalWidth < 3840 || (scalePercent is >= 150 and <= 225);

        return new DpiMetrics(
            scaleRatio,
            effectiveLogicalWidth,
            effectiveLogicalHeight,
            rootFontSizePx,
            isOptimalFor4K);
    }
}
