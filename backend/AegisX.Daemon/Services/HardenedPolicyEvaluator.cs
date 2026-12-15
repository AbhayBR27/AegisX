using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AegisX.Daemon.Configuration;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Win32.SafeHandles;

namespace AegisX.Daemon.Services;

public sealed record HardenedEvaluationOutcome(
    bool RequiresPrompt,
    TelemetryDecision Decision,
    string TriggeredRule,
    string ArgumentLabel,
    string RawTool,
    string CanonicalTool,
    string ArgumentsDisplay);

public sealed class HardenedPolicyEvaluator
{
    private static readonly Regex EncodedCommandFlagRegex = new(
        @"(?:^|\s)[""']?[-\u2013\u2014\u2015](?:encodedcommand|encodedcomman|encodedcomma|encodedcomm|encodedcom|encodedco|encodedc|encoded|encode|encod|enco|enc|ec|en|e)[""']?(?:\s+|:)(?:""\s*([A-Za-z0-9+/=]+)\s*""|'\s*([A-Za-z0-9+/=]+)\s*'|([A-Za-z0-9+/=]+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> ExactPathPropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "path",
        "file_path",
        "filePath",
        "target_file",
        "target",
        "directory",
        "dir",
        "uri",
        "location",
        "destination",
        "dest",
        "dst",
        "out",
        "out_file",
        "output_file",
        "input_file",
        "target_dir",
        "to",
        "from",
        "source",
        "src",
        "targetPath",
        "source_path",
        "destination_path",
        "folder",
        "root",
        "workdir",
        "cwd",
        "filename",
        "file",
        "files",
        "paths",
        "targets",
        "uris"
    };

    private static readonly string[] PathPropertySubstrings =
    [
        "path",
        "file",
        "dir",
        "uri",
        "location",
        "dest",
        "target",
        "source",
        "folder"
    ];

    private static readonly string[] NonPathPropertySuffixes =
    [
        "content",
        "contents",
        "body",
        "text",
        "data",
        "encoding",
        "mode",
        "permission",
        "permissions",
        "pattern",
        "patterns"
    ];

    private static readonly HashSet<string> ShellCommandPrefixPropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "command",
        "cmd",
        "cmdline",
        "command_line",
        "commandLine",
        "executable",
        "program",
        "file",
        "script"
    };

    private static readonly HashSet<string> ShellArgsPropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "args",
        "arguments"
    };

    private static readonly HashSet<string> ExactCommandPropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "command",
        "cmd",
        "script",
        "args",
        "arguments",
        "cmdline",
        "command_line",
        "commandLine",
        "executable",
        "program",
        "file"
    };

    private readonly PolicyEngineOptions _options;
    private readonly ILogger<HardenedPolicyEvaluator> _logger;

    public HardenedPolicyEvaluator(
        IOptions<AegisOptions> options,
        ILogger<HardenedPolicyEvaluator> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value.PolicyEngine;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public static string NormalizeCanonicalTool(string rawTool) =>
        ToolActionMapper.NormalizeTool(rawTool);

    public static bool IsPathTool(string canonicalTool) =>
        canonicalTool is "read_file" or "write_file" or "delete_file" or "list_directory" or "search_file" or "search_files";

    public static bool IsShellTool(string canonicalTool) =>
        canonicalTool is "execute_command";

    public HardenedEvaluationOutcome Evaluate(
        ProjectWorkspace workspace,
        AgentConfig agent,
        string rawToolInput,
        string? argumentsJson,
        string? argumentsSummary,
        IReadOnlySet<string>? sessionApprovedTools = null,
        bool suppressShellBasicRuleInheritance = false)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        ArgumentNullException.ThrowIfNull(agent);

        var safeArgumentsJson = argumentsJson ?? string.Empty;
        var rawTool = string.IsNullOrWhiteSpace(rawToolInput) ? "unknown_tool" : rawToolInput.Trim();
        var canonicalTool = NormalizeCanonicalTool(rawTool);
        var extracted = ExtractArguments(canonicalTool, safeArgumentsJson);
        var displayArgs = BuildArgumentsDisplay(argumentsSummary, extracted, safeArgumentsJson);

        if (!workspace.EffectiveGuardAttached)
        {
            return new HardenedEvaluationOutcome(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Allowed,
                TriggeredRule: "Guard Detached (Workspace Guard Bypassed)",
                ArgumentLabel: "Tool Arguments",
                RawTool: rawTool,
                CanonicalTool: canonicalTool,
                ArgumentsDisplay: displayArgs);
        }

        if (!agent.GuardAttached)
        {
            return new HardenedEvaluationOutcome(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Allowed,
                TriggeredRule: "Guard Bypassed (Agent Guard Detached)",
                ArgumentLabel: "Tool Arguments",
                RawTool: rawTool,
                CanonicalTool: canonicalTool,
                ArgumentsDisplay: displayArgs);
        }

        if (canonicalTool == ToolActionMapper.DelegateAgent)
        {
            var blockedBasicLabels = GetBlockedBasicActionLabels(workspace, agent);
            if (blockedBasicLabels.Count > 0)
            {
                return new HardenedEvaluationOutcome(
                    RequiresPrompt: false,
                    Decision: TelemetryDecision.Blocked,
                    TriggeredRule: ToolActionMapper.BuildRestrictionMessage(
                        ToolActionMapper.DelegateAgent,
                        workspace.Path,
                        agent.Name),
                    ArgumentLabel: "Blocked Subagent Bypass",
                    RawTool: rawTool,
                    CanonicalTool: canonicalTool,
                    ArgumentsDisplay: displayArgs);
            }
        }

        var effectiveAgent = CreateEffectiveAgentForTool(workspace, agent, rawTool, canonicalTool);
        var normalizedSessionTools = NormalizeSessionApprovedSet(agent.Id, rawTool, canonicalTool, sessionApprovedTools);

        bool anyRequiresPrompt = false;
        bool anySessionApproved = false;
        PolicyEvaluationResult? firstPromptResult = null;
        PolicyEvaluationResult? lastAllowResult = null;

        var candidates = extracted.Count > 0 ? extracted : [string.Empty];

        foreach (var candidate in candidates)
        {
            if (IsPathTool(canonicalTool))
            {
                if (canonicalTool is "write_file" or "delete_file" &&
                    IsClassRuleFolderTarget(workspace.Path, candidate))
                {
                    return new HardenedEvaluationOutcome(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: ToolActionMapper.ClassFolderProtectionMessage,
                        ArgumentLabel: "Protected .agent-rules/ Guardrail Path",
                        RawTool: rawTool,
                        CanonicalTool: canonicalTool,
                        ArgumentsDisplay: displayArgs);
                }

                var pathBlock = EvaluateHardenedPathChecks(agent, candidate);
                if (pathBlock is not null)
                {
                    return new HardenedEvaluationOutcome(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: pathBlock.TriggeredRule,
                        ArgumentLabel: pathBlock.ArgumentLabel,
                        RawTool: rawTool,
                        CanonicalTool: canonicalTool,
                        ArgumentsDisplay: displayArgs);
                }
            }
            else if (IsShellTool(canonicalTool))
            {
                var shellBlock = EvaluateHardenedShellChecks(agent, candidate);
                if (shellBlock is not null)
                {
                    return new HardenedEvaluationOutcome(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: shellBlock.TriggeredRule,
                        ArgumentLabel: shellBlock.ArgumentLabel,
                        RawTool: rawTool,
                        CanonicalTool: canonicalTool,
                        ArgumentsDisplay: displayArgs);
                }

                if (!suppressShellBasicRuleInheritance)
                {
                    var shellBasicBlock = EvaluateShellBasicRuleInheritance(
                        workspace,
                        agent,
                        candidate,
                        sessionApprovedTools,
                        out var inheritedPrompt);
                    if (shellBasicBlock is not null)
                    {
                        return new HardenedEvaluationOutcome(
                            RequiresPrompt: false,
                            Decision: TelemetryDecision.Blocked,
                            TriggeredRule: shellBasicBlock.TriggeredRule,
                            ArgumentLabel: shellBasicBlock.ArgumentLabel,
                            RawTool: rawTool,
                            CanonicalTool: canonicalTool,
                            ArgumentsDisplay: displayArgs);
                    }

                    if (inheritedPrompt is not null)
                    {
                        anyRequiresPrompt = true;
                        firstPromptResult ??= inheritedPrompt;
                    }
                }

                var shellCommandBlock = EvaluateShellCommandRuleInheritance(workspace, agent, candidate);
                if (shellCommandBlock is not null)
                {
                    return new HardenedEvaluationOutcome(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: shellCommandBlock.TriggeredRule,
                        ArgumentLabel: shellCommandBlock.ArgumentLabel,
                        RawTool: rawTool,
                        CanonicalTool: canonicalTool,
                        ArgumentsDisplay: displayArgs);
                }
            }

            // Delegate permission/session check to AegisX.Core.Services.PolicyEngine.
            // Hardened pre-checks above already validated all path/shell rules, so pass
            // rawTool to evaluate the exact (or mapped canonical) permission and session entry.
            var coreResult = PolicyEngine.EvaluateToolCall(
                effectiveAgent,
                rawTool,
                candidate,
                normalizedSessionTools);

            if (!coreResult.RequiresPrompt && coreResult.Decision == TelemetryDecision.Blocked)
            {
                var blockReason = coreResult.TriggeredRule.StartsWith("Explicit Tool Block", StringComparison.OrdinalIgnoreCase)
                    ? ToolActionMapper.BuildRestrictionMessage(canonicalTool, workspace.Path, agent.Name)
                    : coreResult.TriggeredRule;

                return new HardenedEvaluationOutcome(
                    RequiresPrompt: false,
                    Decision: TelemetryDecision.Blocked,
                    TriggeredRule: blockReason,
                    ArgumentLabel: coreResult.ArgumentLabel,
                    RawTool: rawTool,
                    CanonicalTool: canonicalTool,
                    ArgumentsDisplay: displayArgs);
            }

            if (coreResult.RequiresPrompt)
            {
                anyRequiresPrompt = true;
                firstPromptResult ??= coreResult;
            }
            else
            {
                if (coreResult.Decision == TelemetryDecision.Approved)
                {
                    anySessionApproved = true;
                }

                lastAllowResult = coreResult;
            }
        }

        if (anyRequiresPrompt && firstPromptResult is not null)
        {
            return new HardenedEvaluationOutcome(
                RequiresPrompt: true,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: firstPromptResult.TriggeredRule,
                ArgumentLabel: firstPromptResult.ArgumentLabel,
                RawTool: rawTool,
                CanonicalTool: canonicalTool,
                ArgumentsDisplay: displayArgs);
        }

        var finalDecision = anySessionApproved ? TelemetryDecision.Approved : TelemetryDecision.Allowed;
        var finalRule = lastAllowResult?.TriggeredRule ?? $"Workspace Policy (Within {agent.WorkspacePath})";
        var finalLabel = lastAllowResult?.ArgumentLabel ?? "Allowed Tool Argument";

        return new HardenedEvaluationOutcome(
            RequiresPrompt: false,
            Decision: finalDecision,
            TriggeredRule: finalRule,
            ArgumentLabel: finalLabel,
            RawTool: rawTool,
            CanonicalTool: canonicalTool,
            ArgumentsDisplay: displayArgs);
    }

    private PolicyEvaluationResult? EvaluateHardenedPathChecks(AgentConfig agent, string candidatePath)
    {
        var trimmed = (candidatePath ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        var normalizedSeparators = trimmed.Replace('/', '\\');

        if (_options.BlockDevicePaths &&
            (normalizedSeparators.StartsWith(@"\\?\", StringComparison.Ordinal) ||
             normalizedSeparators.StartsWith(@"\\.\", StringComparison.Ordinal)))
        {
            return new PolicyEvaluationResult(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: $"Device Path Blocked (Win32 namespace prefix rejected for {agent.ProjectName})",
                ArgumentLabel: "Blocked Path Argument");
        }

        if (_options.BlockAlternateDataStreams && HasAlternateDataStream(normalizedSeparators))
        {
            return new PolicyEvaluationResult(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: "NTFS Alternate Data Stream Blocked",
                ArgumentLabel: "Blocked Path Argument");
        }

        // Reject drive-relative paths (e.g., "C:secret.txt" or "C:")
        if (normalizedSeparators.Length >= 2 &&
            char.IsLetter(normalizedSeparators[0]) &&
            normalizedSeparators[1] == ':' &&
            !Path.IsPathFullyQualified(normalizedSeparators))
        {
            return new PolicyEvaluationResult(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: $"Drive-Relative Path Blocked (Target violates {agent.ProjectName} jail rules)",
                ArgumentLabel: "Blocked Path Argument");
        }

        // Resolve root-relative ("\...") and relative paths against WorkspacePath before jail checks
        string resolvedCandidate;
        try
        {
            resolvedCandidate = string.IsNullOrWhiteSpace(agent.WorkspacePath)
                ? Path.GetFullPath(normalizedSeparators)
                : Path.GetFullPath(normalizedSeparators, Path.GetFullPath(agent.WorkspacePath));
        }
        catch
        {
            return new PolicyEvaluationResult(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: $"Strict Path Jail (Invalid path rejected for {agent.ProjectName})",
                ArgumentLabel: "Blocked Path Argument");
        }

        if (!PolicyEngine.IsPathAllowedByJail(agent.WorkspacePath, agent.PathJailPatterns, trimmed) ||
            !PolicyEngine.IsPathAllowedByJail(agent.WorkspacePath, agent.PathJailPatterns, resolvedCandidate))
        {
            return new PolicyEvaluationResult(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: $"Strict Path Jail (Target violates {agent.ProjectName} jail rules)",
                ArgumentLabel: "Blocked Path Argument");
        }

        bool allowEnvSecrets = IsEnvReadExplicitlyAllowed(agent);
        if (!allowEnvSecrets &&
            (MatchesProtectedSecretPattern(trimmed) || MatchesProtectedSecretPattern(resolvedCandidate)))
        {
            return new PolicyEvaluationResult(
                RequiresPrompt: false,
                Decision: TelemetryDecision.Blocked,
                TriggeredRule: "Sensitive Credential Protection (Protected secret pattern matched)",
                ArgumentLabel: "Blocked Path Argument");
        }

        if (_options.ResolveSymlinksAndJunctions)
        {
            var canonicalRoot = string.IsNullOrWhiteSpace(agent.WorkspacePath)
                ? agent.WorkspacePath
                : TryResolveFinalTargetPath(agent.WorkspacePath, agent.WorkspacePath) ?? agent.WorkspacePath;
            var canonicalJailPatterns = agent.PathJailPatterns
                .Select(p =>
                {
                    if (string.IsNullOrWhiteSpace(p) || string.IsNullOrWhiteSpace(agent.WorkspacePath) ||
                        string.Equals(canonicalRoot, agent.WorkspacePath, StringComparison.OrdinalIgnoreCase))
                    {
                        return p;
                    }

                    return p.StartsWith(agent.WorkspacePath, StringComparison.OrdinalIgnoreCase)
                        ? canonicalRoot + p[agent.WorkspacePath.Length..]
                        : p;
                })
                .ToList();

            var resolvedTarget = TryResolveFinalTargetPath(canonicalRoot, resolvedCandidate);
            if (resolvedTarget is not null)
            {
                if (!PolicyEngine.IsPathAllowedByJail(canonicalRoot, canonicalJailPatterns, resolvedTarget))
                {
                    return new PolicyEvaluationResult(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: $"Symlink/Junction Escape Blocked (Resolved target escapes {agent.ProjectName} jail)",
                        ArgumentLabel: "Blocked Path Argument");
                }

                if (!allowEnvSecrets && MatchesProtectedSecretPattern(resolvedTarget))
                {
                    return new PolicyEvaluationResult(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: "Sensitive Credential Protection (Resolved symlink target matches secret pattern)",
                        ArgumentLabel: "Blocked Path Argument");
                }
            }
        }

        return null;
    }

    private static PolicyEvaluationResult? EvaluateShellCommandRuleInheritance(
        ProjectWorkspace workspace,
        AgentConfig agent,
        string rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
        {
            return null;
        }

        var commandsToInspect = new List<string> { rawCommand };
        foreach (var decodedCommand in TryDecodeAllPowerShellEncodedCommands(rawCommand))
        {
            commandsToInspect.Add(decodedCommand);
        }

        foreach (var commandVariant in commandsToInspect)
        {
            foreach (var inferredCommandTool in ToolActionMapper.ClassifyShellCommandTools(commandVariant))
            {
                var explicitPerm = agent.Permissions.FirstOrDefault(p =>
                    string.Equals(ToolActionMapper.NormalizeTool(p.Tool), inferredCommandTool, StringComparison.OrdinalIgnoreCase));
                if (explicitPerm is null)
                {
                    continue;
                }

                if (explicitPerm.Decision == PolicyRuleDecision.Block)
                {
                    return new PolicyEvaluationResult(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: ToolActionMapper.BuildRestrictionMessage(inferredCommandTool, workspace.Path, agent.Name),
                        ArgumentLabel: $"Shell Inherited Command Rule ({inferredCommandTool})");
                }
            }
        }

        return null;
    }

    private static PolicyEvaluationResult? EvaluateShellBasicRuleInheritance(
        ProjectWorkspace workspace,
        AgentConfig agent,
        string rawCommand,
        IReadOnlySet<string>? sessionApprovedTools,
        out PolicyEvaluationResult? askPromptResult)
    {
        askPromptResult = null;
        if (string.IsNullOrWhiteSpace(rawCommand))
        {
            return null;
        }

        var commandsToInspect = new List<string> { rawCommand };
        foreach (var decodedCommand in TryDecodeAllPowerShellEncodedCommands(rawCommand))
        {
            commandsToInspect.Add(decodedCommand);
        }

        foreach (var commandVariant in commandsToInspect)
        {
            foreach (var inferredBasicTool in ToolActionMapper.ClassifyShellBasicTools(commandVariant))
            {
                var effective = CreateEffectiveAgentForTool(workspace, agent, inferredBasicTool, inferredBasicTool);
                var decision = effective.Permissions.FirstOrDefault()?.Decision
                    ?? ToolActionMapper.GetBaselineDecisionForUnconfiguredTool(inferredBasicTool);

                if (decision == PolicyRuleDecision.Block)
                {
                    return new PolicyEvaluationResult(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: ToolActionMapper.BuildRestrictionMessage(inferredBasicTool, workspace.Path, agent.Name),
                        ArgumentLabel: $"Shell Inherited Basic Rule ({inferredBasicTool})");
                }

                if (decision == PolicyRuleDecision.Ask && askPromptResult is null)
                {
                    var normalizedSession = NormalizeSessionApprovedSet(agent.Id, inferredBasicTool, inferredBasicTool, sessionApprovedTools);
                    if (!normalizedSession.Contains($"{agent.Id}:{inferredBasicTool}"))
                    {
                        askPromptResult = new PolicyEvaluationResult(
                            RequiresPrompt: true,
                            Decision: TelemetryDecision.Blocked,
                            TriggeredRule: $"Interactive Approval Policy ({inferredBasicTool} via shell command requires developer confirmation)",
                            ArgumentLabel: $"Shell Inherited Basic Rule ({inferredBasicTool})");
                    }
                }
            }
        }

        return null;
    }

    private static bool IsEnvReadExplicitlyAllowed(AgentConfig agent)
    {
        var envPerm = agent.Permissions.FirstOrDefault(p =>
            string.Equals(ToolActionMapper.NormalizeTool(p.Tool), ToolActionMapper.EnvRead, StringComparison.OrdinalIgnoreCase));
        return envPerm is not null && envPerm.Decision == PolicyRuleDecision.Allow;
    }

    private PolicyEvaluationResult? EvaluateHardenedShellChecks(AgentConfig agent, string rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand) || agent.ShellRegexPatterns.Count == 0)
        {
            return null;
        }

        var commandsToInspect = new List<string> { rawCommand };
        foreach (var decodedCommand in TryDecodeAllPowerShellEncodedCommands(rawCommand))
        {
            commandsToInspect.Add(decodedCommand);
        }

        var timeout = TimeSpan.FromMilliseconds(Math.Clamp(_options.RegexTimeoutMs, 10, 5000));

        foreach (var pattern in agent.ShellRegexPatterns)
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            foreach (var commandVariant in commandsToInspect)
            {
                try
                {
                    if (IsRegexMatchSafe(commandVariant, pattern, timeout))
                    {
                        return new PolicyEvaluationResult(
                            RequiresPrompt: false,
                            Decision: TelemetryDecision.Blocked,
                            TriggeredRule: $"Shell Regex Block ({pattern})",
                            ArgumentLabel: "Blocked Command Argument");
                    }
                }
                catch (RegexMatchTimeoutException ex)
                {
                    _logger.LogWarning(
                        ex,
                        "Shell regex evaluation timed out after {TimeoutMs}ms for agent {AgentId} and pattern {Pattern}; failing closed.",
                        _options.RegexTimeoutMs,
                        agent.Id,
                        pattern);

                    return new PolicyEvaluationResult(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: $"Shell Regex Timeout Fail-Closed ({pattern})",
                        ArgumentLabel: "Blocked Command Argument");
                }
                catch (ArgumentException ex)
                {
                    _logger.LogWarning(
                        ex,
                        "Invalid shell regex pattern {Pattern} configured for agent {AgentId}; failing closed.",
                        pattern,
                        agent.Id);

                    return new PolicyEvaluationResult(
                        RequiresPrompt: false,
                        Decision: TelemetryDecision.Blocked,
                        TriggeredRule: $"Invalid Shell Regex Fail-Closed ({pattern})",
                        ArgumentLabel: "Blocked Command Argument");
                }
            }
        }

        return null;
    }

    private static bool IsRegexMatchSafe(string input, string pattern, TimeSpan timeout)
    {
        try
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, timeout);
        }
        catch (NotSupportedException)
        {
            // Patterns with backreferences or lookarounds unsupported by NonBacktracking fall back to bounded timeout.
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase, timeout);
        }
        catch (ArgumentException ex) when (ex.Message.Contains("NonBacktracking", StringComparison.OrdinalIgnoreCase))
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase, timeout);
        }
    }

    public static bool TryDecodePowerShellEncodedCommand(string command, out string decodedCommand)
    {
        var decodedList = TryDecodeAllPowerShellEncodedCommands(command);
        if (decodedList.Count > 0)
        {
            decodedCommand = decodedList[0];
            return true;
        }

        decodedCommand = string.Empty;
        return false;
    }

    public static IReadOnlyList<string> TryDecodeAllPowerShellEncodedCommands(string command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return [];
        }

        var decodedResults = new List<string>();
        try
        {
            var matches = EncodedCommandFlagRegex.Matches(command);
            foreach (Match match in matches)
            {
                if (!match.Success)
                {
                    continue;
                }

                var base64 = (match.Groups[1].Success
                    ? match.Groups[1].Value
                    : match.Groups[2].Success
                        ? match.Groups[2].Value
                        : match.Groups[3].Value).Trim();

                if (string.IsNullOrWhiteSpace(base64))
                {
                    continue;
                }

                try
                {
                    byte[] rawBytes = Convert.FromBase64String(base64);
                    var decoded = Encoding.Unicode.GetString(rawBytes);
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        decodedResults.Add(decoded);
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return decodedResults;
    }

    public bool MatchesProtectedSecretPattern(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || _options.ProtectedSecretPatterns.Count == 0)
        {
            return false;
        }

        var normalizedRaw = path.Trim().Replace('\\', '/');
        var rawSegments = normalizedRaw.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var cleanSegments = rawSegments
            .Select(seg => seg is "." or ".." ? seg : seg.TrimEnd('.', ' '))
            .Where(seg => !string.IsNullOrEmpty(seg))
            .ToArray();

        if (cleanSegments.Length == 0)
        {
            return false;
        }

        var normalized = string.Join('/', cleanSegments);
        var fileName = cleanSegments[^1];
        var timeout = TimeSpan.FromMilliseconds(Math.Clamp(_options.RegexTimeoutMs, 10, 5000));

        foreach (var rawPattern in _options.ProtectedSecretPatterns)
        {
            if (string.IsNullOrWhiteSpace(rawPattern))
            {
                continue;
            }

            var pattern = rawPattern.Trim().Replace('\\', '/');
            if (pattern.Contains('/'))
            {
                var suffixRegex = "^(?:.*/)?" + GlobToRegexBody(pattern.TrimStart('/')) + "$";
                if (IsGlobRegexMatch(normalized, suffixRegex, timeout))
                {
                    return true;
                }
            }
            else
            {
                var segmentRegex = "^" + GlobToRegexBody(pattern) + "$";
                if (!string.IsNullOrEmpty(fileName) && IsGlobRegexMatch(fileName, segmentRegex, timeout))
                {
                    return true;
                }

                foreach (var segment in cleanSegments)
                {
                    if (IsGlobRegexMatch(segment, segmentRegex, timeout))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static string GlobToRegexBody(string glob)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < glob.Length; i++)
        {
            char c = glob[i];
            if (c == '*')
            {
                if (i + 1 < glob.Length && glob[i + 1] == '*')
                {
                    sb.Append(".*");
                    i++;
                }
                else
                {
                    sb.Append("[^/]*");
                }
            }
            else if (c == '?')
            {
                sb.Append("[^/]");
            }
            else
            {
                sb.Append(Regex.Escape(c.ToString()));
            }
        }

        return sb.ToString();
    }

    private static bool IsGlobRegexMatch(string input, string regexPattern, TimeSpan timeout)
    {
        try
        {
            return Regex.IsMatch(input, regexPattern, RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, timeout);
        }
        catch (RegexMatchTimeoutException)
        {
            return true; // Fail-closed
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool HasAlternateDataStream(string normalizedSeparators)
    {
        int colonIdx = normalizedSeparators.IndexOf(':');
        return colonIdx >= 0 && (colonIdx != 1 || normalizedSeparators.IndexOf(':', 2) >= 0);
    }

    public static string? TryResolveFinalTargetPath(string workspaceRoot, string pathArg)
    {
        if (string.IsNullOrWhiteSpace(pathArg))
        {
            return null;
        }

        var normalized = pathArg.Trim().Replace('/', '\\');
        bool isAbsolute =
            (normalized.Length >= 3 && char.IsLetter(normalized[0]) && normalized[1] == ':' && normalized[2] == '\\') ||
            normalized.StartsWith(@"\\", StringComparison.Ordinal);

        string candidateFullPath;
        try
        {
            candidateFullPath = isAbsolute || string.IsNullOrWhiteSpace(workspaceRoot)
                ? Path.GetFullPath(normalized)
                : Path.GetFullPath(normalized, Path.GetFullPath(workspaceRoot.Trim()));
        }
        catch
        {
            return null;
        }

        try
        {
            const int maxReparseHops = 32;
            var currentCandidate = candidateFullPath;

            for (int hop = 0; hop < maxReparseHops; hop++)
            {
                var root = Path.GetPathRoot(currentCandidate);
                if (string.IsNullOrEmpty(root))
                {
                    return currentCandidate;
                }

                var relative = currentCandidate[root.Length..];
                var segments = relative.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length == 0)
                {
                    return currentCandidate;
                }

                var walked = root;
                bool redirected = false;

                for (int i = 0; i < segments.Length; i++)
                {
                    walked = Path.Combine(walked, segments[i]);
                    bool isLast = i == segments.Length - 1;

                    string? linkTarget = null;

                    if (Directory.Exists(walked))
                    {
                        var dirInfo = new DirectoryInfo(walked);
                        linkTarget = ResolveReparseTargetPath(dirInfo);
                    }
                    else if (isLast && File.Exists(walked))
                    {
                        var fileInfo = new FileInfo(walked);
                        linkTarget = ResolveReparseTargetPath(fileInfo);
                    }
                    else
                    {
                        // Also check broken/dangling reparse points (e.g., junction whose target does not exist).
                        var dirInfo = new DirectoryInfo(walked);
                        if (!string.IsNullOrEmpty(dirInfo.LinkTarget))
                        {
                            linkTarget = ResolveReparseTargetPath(dirInfo);
                        }
                        else if (isLast)
                        {
                            var fileInfo = new FileInfo(walked);
                            if (!string.IsNullOrEmpty(fileInfo.LinkTarget))
                            {
                                linkTarget = ResolveReparseTargetPath(fileInfo);
                            }
                        }
                    }

                    if (!string.IsNullOrEmpty(linkTarget))
                    {
                        var reanchored = linkTarget;
                        for (int j = i + 1; j < segments.Length; j++)
                        {
                            reanchored = Path.Combine(reanchored, segments[j]);
                        }

                        currentCandidate = Path.GetFullPath(reanchored);
                        redirected = true;
                        break;
                    }

                    if (!Directory.Exists(walked) && !(isLast && File.Exists(walked)))
                    {
                        // Remaining segments do not exist on disk; resolve walked parent via kernel handle if possible and append tail.
                        var existingParent = Path.GetDirectoryName(walked);
                        var resolvedParent = !string.IsNullOrWhiteSpace(existingParent) && Directory.Exists(existingParent)
                            ? ResolveFinalPathByKernelHandle(existingParent) ?? existingParent
                            : existingParent ?? walked;

                        var nonExistentTail = Path.Combine(resolvedParent, segments[i]);
                        for (int j = i + 1; j < segments.Length; j++)
                        {
                            nonExistentTail = Path.Combine(nonExistentTail, segments[j]);
                        }

                        return Path.GetFullPath(nonExistentTail);
                    }
                }

                if (!redirected)
                {
                    // Finalize with Win32 GetFinalPathNameByHandleW to resolve DOS 8.3 short aliases & final mount targets.
                    return ResolveFinalPathByKernelHandle(currentCandidate) ?? currentCandidate;
                }
            }

            return ResolveFinalPathByKernelHandle(currentCandidate) ?? currentCandidate;
        }
        catch
        {
            return ResolveFinalPathByKernelHandle(candidateFullPath) ?? candidateFullPath;
        }
    }

    private const uint FileShareReadWriteDelete = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint VolumeNameDos = 0x0;

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    internal static string? ResolveFinalPathByKernelHandle(string existingPath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(existingPath))
        {
            return null;
        }

        if (!File.Exists(existingPath) && !Directory.Exists(existingPath))
        {
            return null;
        }

        try
        {
            using var handle = CreateFileW(
                existingPath,
                dwDesiredAccess: 0,
                FileShareReadWriteDelete,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics,
                IntPtr.Zero);

            if (handle.IsInvalid)
            {
                return null;
            }

            uint required = GetFinalPathNameByHandleW(handle, Array.Empty<char>(), 0, VolumeNameDos);
            if (required == 0 || required > 32768)
            {
                return null;
            }

            var buffer = new char[required];
            uint written = GetFinalPathNameByHandleW(handle, buffer, required, VolumeNameDos);
            if (written == 0 || written >= required)
            {
                return null;
            }

            return StripExtendedPathPrefix(new string(buffer, 0, (int)written));
        }
        catch
        {
            return null;
        }
    }

    private static string StripExtendedPathPrefix(string fullName)
    {
        if (fullName.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + fullName[@"\\?\UNC\".Length..];
        }

        if (fullName.Length >= 6 &&
            fullName.StartsWith(@"\\?\", StringComparison.Ordinal) &&
            char.IsLetter(fullName[4]) &&
            fullName[5] == ':')
        {
            return fullName[4..];
        }

        return fullName;
    }

    private static string? ResolveReparseTargetPath(FileSystemInfo info)
    {
        FileSystemInfo? resolved = null;
        try
        {
            resolved = info.ResolveLinkTarget(returnFinalTarget: true);
        }
        catch (IOException)
        {
            // Target may not exist (dangling symlink/junction); fall back to immediate link target.
        }

        if (resolved is null && !string.IsNullOrEmpty(info.LinkTarget))
        {
            try
            {
                resolved = info.ResolveLinkTarget(returnFinalTarget: false);
            }
            catch (IOException)
            {
                return null;
            }
        }

        if (resolved is null)
        {
            return null;
        }

        var fullName = resolved.FullName;
        if (fullName.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + fullName[@"\\?\UNC\".Length..];
        }

        if (fullName.Length >= 7 &&
            fullName.StartsWith(@"\\?\", StringComparison.Ordinal) &&
            char.IsLetter(fullName[4]) &&
            fullName[5] == ':')
        {
            return fullName[4..];
        }

        return fullName;
    }

    public static IReadOnlyList<string> ExtractArguments(string canonicalTool, string? argumentsJson)
    {
        if (string.IsNullOrWhiteSpace(argumentsJson))
        {
            return [];
        }

        var trimmed = argumentsJson.Trim();
        if (!trimmed.StartsWith('{') && !trimmed.StartsWith('[') && !trimmed.StartsWith('"'))
        {
            return [trimmed];
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            var root = doc.RootElement;
            var results = new List<string>();

            if (root.ValueKind == JsonValueKind.String)
            {
                var str = root.GetString();
                if (!string.IsNullOrWhiteSpace(str))
                {
                    results.Add(NormalizeExtractedCandidate(str));
                }

                return results;
            }

            if (root.ValueKind == JsonValueKind.Array)
            {
                CollectArrayValuesRecursive(canonicalTool, root, enclosingPropertyName: null, results, collectAllStrings: true);
                return results.Distinct(StringComparer.Ordinal).ToList();
            }

            if (root.ValueKind == JsonValueKind.Object)
            {
                CollectObjectValuesRecursive(canonicalTool, root, results);

                if (results.Count > 0)
                {
                    return results.Distinct(StringComparer.Ordinal).ToList();
                }

                // Fallback: collect top-level string properties if tool uses a custom schema
                foreach (var prop in root.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.String &&
                        prop.Value.GetString() is { } fallbackVal &&
                        !string.IsNullOrWhiteSpace(fallbackVal))
                    {
                        results.Add(NormalizeExtractedCandidate(fallbackVal));
                    }
                }

                return results.Distinct(StringComparer.Ordinal).ToList();
            }
        }
        catch (JsonException)
        {
            return [trimmed];
        }

        return [trimmed];
    }

    private static void CollectObjectValuesRecursive(
        string canonicalTool,
        JsonElement obj,
        List<string> results)
    {
        bool isShell = IsShellTool(canonicalTool);
        List<string>? shellCommands = null;
        List<string>? shellArgs = null;

        foreach (var prop in obj.EnumerateObject())
        {
            bool matchesKey = IsTargetPropertyName(canonicalTool, prop.Name);

            switch (prop.Value.ValueKind)
            {
                case JsonValueKind.String:
                    if (matchesKey &&
                        prop.Value.GetString() is { } strVal &&
                        !string.IsNullOrWhiteSpace(strVal))
                    {
                        var normalized = NormalizeExtractedCandidate(strVal);
                        results.Add(normalized);

                        if (isShell)
                        {
                            if (ShellArgsPropertyNames.Contains(prop.Name))
                            {
                                (shellArgs ??= []).Add(normalized);
                            }
                            else if (IsShellCommandPrefixProperty(prop.Name))
                            {
                                (shellCommands ??= []).Add(normalized);
                            }
                        }
                    }

                    break;

                case JsonValueKind.Array:
                    List<string>? arrayStrings = null;
                    CollectArrayValuesRecursive(
                        canonicalTool,
                        prop.Value,
                        prop.Name,
                        results,
                        collectAllStrings: matchesKey,
                        collectedStrings: isShell && (ShellArgsPropertyNames.Contains(prop.Name) || IsShellCommandPrefixProperty(prop.Name))
                            ? (arrayStrings = [])
                            : null);

                    if (isShell && arrayStrings is { Count: > 0 })
                    {
                        if (ShellArgsPropertyNames.Contains(prop.Name))
                        {
                            (shellArgs ??= []).AddRange(arrayStrings);
                        }
                        else if (IsShellCommandPrefixProperty(prop.Name))
                        {
                            (shellCommands ??= []).Add(string.Join(' ', arrayStrings));
                        }
                    }

                    break;

                case JsonValueKind.Object:
                    CollectObjectValuesRecursive(canonicalTool, prop.Value, results);
                    break;
            }
        }

        if (isShell && shellCommands is { Count: > 0 } && shellArgs is { Count: > 0 })
        {
            var joinedArgs = string.Join(' ', shellArgs);
            foreach (var cmd in shellCommands)
            {
                results.Add($"{cmd} {joinedArgs}");
            }
        }
    }

    private static bool IsShellCommandPrefixProperty(string propertyName) =>
        !ShellArgsPropertyNames.Contains(propertyName) &&
        (ShellCommandPrefixPropertyNames.Contains(propertyName) ||
         propertyName.Contains("command", StringComparison.OrdinalIgnoreCase) ||
         propertyName.Contains("script", StringComparison.OrdinalIgnoreCase));

    private static void CollectArrayValuesRecursive(
        string canonicalTool,
        JsonElement array,
        string? enclosingPropertyName,
        List<string> results,
        bool collectAllStrings,
        List<string>? collectedStrings = null)
    {
        var stringElements = new List<string>();

        foreach (var item in array.EnumerateArray())
        {
            switch (item.ValueKind)
            {
                case JsonValueKind.String:
                    if (collectAllStrings &&
                        item.GetString() is { } s &&
                        !string.IsNullOrWhiteSpace(s))
                    {
                        var normalized = NormalizeExtractedCandidate(s);
                        results.Add(normalized);
                        stringElements.Add(normalized);
                        collectedStrings?.Add(normalized);
                    }

                    break;

                case JsonValueKind.Object:
                    CollectObjectValuesRecursive(canonicalTool, item, results);
                    break;

                case JsonValueKind.Array:
                    CollectArrayValuesRecursive(canonicalTool, item, enclosingPropertyName, results, collectAllStrings, collectedStrings);
                    break;
            }
        }

        // For shell tools with args array (e.g. ["-enc", "<base64>"]), also inspect the joined command line.
        if (IsShellTool(canonicalTool) &&
            stringElements.Count >= 1 &&
            !string.IsNullOrWhiteSpace(enclosingPropertyName))
        {
            results.Add(string.Join(' ', stringElements));
        }
    }

    private static bool IsTargetPropertyName(string canonicalTool, string propertyName)
    {
        if (string.IsNullOrWhiteSpace(propertyName))
        {
            return false;
        }

        if (IsShellTool(canonicalTool))
        {
            if (ExactCommandPropertyNames.Contains(propertyName))
            {
                return true;
            }

            if (propertyName.Contains("command", StringComparison.OrdinalIgnoreCase) ||
                propertyName.Contains("script", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (ExactPathPropertyNames.Contains(propertyName))
        {
            return true;
        }

        foreach (var excluded in NonPathPropertySuffixes)
        {
            if (propertyName.EndsWith(excluded, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        foreach (var pathPart in PathPropertySubstrings)
        {
            if (propertyName.Contains(pathPart, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizeExtractedCandidate(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && uri.IsFile)
            {
                return uri.LocalPath;
            }

            return trimmed["file:".Length..].TrimStart('/');
        }

        return trimmed;
    }

    private static string BuildArgumentsDisplay(
        string? argumentsSummary,
        IReadOnlyList<string> extracted,
        string argumentsJson)
    {
        if (!string.IsNullOrWhiteSpace(argumentsSummary))
        {
            return argumentsSummary.Trim();
        }

        if (extracted.Count > 0)
        {
            return string.Join(", ", extracted);
        }

        return string.IsNullOrWhiteSpace(argumentsJson) ? "{}" : argumentsJson.Trim();
    }

    private bool IsClassRuleFolderTarget(string? workspacePath, string candidate)
    {
        if (string.IsNullOrWhiteSpace(workspacePath) || string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        if (ToolActionMapper.IsInsideClassRuleFolder(workspacePath, candidate))
        {
            return true;
        }

        if (_options.ResolveSymlinksAndJunctions)
        {
            try
            {
                var fullCandidate = Path.GetFullPath(candidate.Trim().Replace('/', '\\'), Path.GetFullPath(workspacePath));
                var canonicalRoot = TryResolveFinalTargetPath(workspacePath, workspacePath) ?? workspacePath;
                var resolved = TryResolveFinalTargetPath(canonicalRoot, fullCandidate);
                if (!string.IsNullOrWhiteSpace(resolved) &&
                    ToolActionMapper.IsInsideClassRuleFolder(canonicalRoot, resolved))
                {
                    return true;
                }
            }
            catch
            {
                // Ignore invalid path shapes here; EvaluateHardenedPathChecks rejects them cleanly.
            }
        }

        return false;
    }

    internal static AgentConfig? FindConfiguredAgent(
        ProjectWorkspace? workspace,
        string? agentId,
        string? agentName,
        string? processName = null)
    {
        if (workspace is null || workspace.Agents.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(agentId))
        {
            var trimmedId = agentId.Trim();
            var byId = workspace.Agents.FirstOrDefault(a =>
                string.Equals(a.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
            if (byId is not null)
            {
                return byId;
            }
        }

        var candidateTokens = new[] { agentName, processName }
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s!.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (candidateTokens.Length == 0)
        {
            return null;
        }

        foreach (var token in candidateTokens)
        {
            var exact = workspace.Agents.FirstOrDefault(a =>
                string.Equals(a.Name, token, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a.ShortName, token, StringComparison.OrdinalIgnoreCase));
            if (exact is not null)
            {
                return exact;
            }
        }

        static string NormalizeAgentKey(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return string.Empty;
            }

            var chars = value.Where(char.IsLetterOrDigit).ToArray();
            return new string(chars).ToLowerInvariant();
        }

        foreach (var token in candidateTokens)
        {
            var normToken = NormalizeAgentKey(token);
            if (string.IsNullOrEmpty(normToken))
            {
                continue;
            }

            var normExact = workspace.Agents.FirstOrDefault(a =>
                NormalizeAgentKey(a.Name) == normToken ||
                NormalizeAgentKey(a.ShortName) == normToken);
            if (normExact is not null)
            {
                return normExact;
            }

            var containsMatches = workspace.Agents.Where(a =>
            {
                var nName = NormalizeAgentKey(a.Name);
                var nShort = NormalizeAgentKey(a.ShortName);
                return (!string.IsNullOrEmpty(nName) && (nName.Contains(normToken, StringComparison.Ordinal) || normToken.Contains(nName, StringComparison.Ordinal))) ||
                       (!string.IsNullOrEmpty(nShort) && (nShort.Contains(normToken, StringComparison.Ordinal) || normToken.Contains(nShort, StringComparison.Ordinal)));
            }).ToList();

            if (containsMatches.Count == 1)
            {
                return containsMatches[0];
            }
        }

        return null;
    }

    internal static IReadOnlyList<string> GetBlockedBasicActionLabels(ProjectWorkspace workspace, AgentConfig? agent = null)
    {
        var effectiveAgent = agent ?? new AgentConfig
        {
            Id = $"runtime-{workspace.Id}",
            Name = "Workspace Agent",
            ShortName = "Agent",
            ProjectId = workspace.Id,
            ProjectName = workspace.Name,
            WorkspacePath = workspace.Path,
            GuardAttached = true
        };

        var labels = new List<string>();
        foreach (var basicTool in ToolActionMapper.BasicRuleTools)
        {
            var eff = CreateEffectiveAgentForTool(workspace, effectiveAgent, basicTool, basicTool);
            var dec = eff.Permissions.FirstOrDefault()?.Decision
                ?? ToolActionMapper.GetBaselineDecisionForUnconfiguredTool(basicTool);
            if (dec == PolicyRuleDecision.Block)
            {
                labels.Add(basicTool switch
                {
                    ToolActionMapper.ReadFile => "read",
                    ToolActionMapper.ListDirectory => "directory listing",
                    ToolActionMapper.SearchFile => "file search",
                    _ => basicTool
                });
            }
        }

        return labels;
    }

    private static AgentConfig CreateEffectiveAgentForTool(
        ProjectWorkspace workspace,
        AgentConfig agent,
        string rawTool,
        string canonicalTool)
    {
        ToolPermission? matchedPermission;
        if (ToolActionMapper.IsBasicRuleTool(canonicalTool))
        {
            var projectBasic = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules)
                .FirstOrDefault(r => string.Equals(r.Tool, canonicalTool, StringComparison.OrdinalIgnoreCase));

            var agentBasic = agent.Permissions.FirstOrDefault(p =>
                string.Equals(ToolActionMapper.NormalizeTool(p.Tool), canonicalTool, StringComparison.OrdinalIgnoreCase));

            matchedPermission = agent.OverrideBasicRules && agentBasic is not null
                ? agentBasic
                : projectBasic;
        }
        else
        {
            matchedPermission =
                agent.Permissions.FirstOrDefault(p => string.Equals(p.Tool, rawTool, StringComparison.OrdinalIgnoreCase)) ??
                agent.Permissions.FirstOrDefault(p => string.Equals(ToolActionMapper.NormalizeTool(p.Tool), canonicalTool, StringComparison.OrdinalIgnoreCase));
        }

        var resolvedDecision = matchedPermission?.Decision
            ?? ToolActionMapper.GetBaselineDecisionForUnconfiguredTool(canonicalTool);
        var resolvedScope = matchedPermission?.Scope ?? "Workspace Baseline";

        var effective = new AgentConfig
        {
            Id = agent.Id,
            Name = agent.Name,
            ShortName = agent.ShortName,
            ProjectId = agent.ProjectId,
            ProjectName = agent.ProjectName,
            WorkspacePath = agent.WorkspacePath,
            GuardAttached = agent.GuardAttached,
            Connected = agent.Connected
        };

        foreach (var pattern in agent.PathJailPatterns)
        {
            effective.PathJailPatterns.Add(pattern);
        }

        foreach (var regex in agent.ShellRegexPatterns)
        {
            effective.ShellRegexPatterns.Add(regex);
        }

        effective.Permissions.Add(new ToolPermission
        {
            Tool = rawTool,
            Scope = resolvedScope,
            Decision = resolvedDecision,
            IsCustomized = matchedPermission?.IsCustomized ?? false
        });

        if (!string.Equals(canonicalTool, ToolActionMapper.EnvRead, StringComparison.OrdinalIgnoreCase) &&
            IsEnvReadExplicitlyAllowed(agent))
        {
            effective.Permissions.Add(new ToolPermission
            {
                Tool = ToolActionMapper.EnvRead,
                Scope = "Secrets & Data",
                Decision = PolicyRuleDecision.Allow,
                IsCustomized = true
            });
        }

        return effective;
    }

    private static HashSet<string> NormalizeSessionApprovedSet(
        string agentId,
        string rawTool,
        string canonicalTool,
        IReadOnlySet<string>? sessionApprovedTools)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (sessionApprovedTools is null || sessionApprovedTools.Count == 0)
        {
            return result;
        }

        foreach (var entry in sessionApprovedTools)
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            if (entry.Contains(':', StringComparison.Ordinal))
            {
                result.Add(entry);
            }
            else
            {
                result.Add($"{agentId}:{entry}");
            }
        }

        // Allow canonical session grant to satisfy rawTool alias or vice-versa when identical agent
        if (result.Contains($"{agentId}:{canonicalTool}") && !string.Equals(rawTool, canonicalTool, StringComparison.OrdinalIgnoreCase))
        {
            result.Add($"{agentId}:{rawTool}");
        }

        return result;
    }
}
