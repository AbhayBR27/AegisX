using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Services;

public sealed class PolicyEvaluationService : IPolicyEvaluationService
{
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly ISessionApprovalRepository _sessionApprovals;
    private readonly ITelemetryRepository _telemetryRepository;
    private readonly IApprovalQueueService _approvalQueue;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly HardenedPolicyEvaluator _evaluator;
    private readonly NamedPipeOptions _pipeOptions;
    private readonly ILogger<PolicyEvaluationService> _logger;
    private readonly IRuleSnapshotCache? _ruleCache;
    private readonly ITelemetryAuditChannel? _auditChannel;

    public PolicyEvaluationService(
        IWorkspaceGuardrailStore guardrailStore,
        ISessionApprovalRepository sessionApprovals,
        ITelemetryRepository telemetryRepository,
        IApprovalQueueService approvalQueue,
        IIpcEventBroadcaster broadcaster,
        HardenedPolicyEvaluator evaluator,
        IOptions<AegisOptions> options,
        ILogger<PolicyEvaluationService> logger,
        IRuleSnapshotCache? ruleCache = null,
        ITelemetryAuditChannel? auditChannel = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _sessionApprovals = sessionApprovals ?? throw new ArgumentNullException(nameof(sessionApprovals));
        _telemetryRepository = telemetryRepository ?? throw new ArgumentNullException(nameof(telemetryRepository));
        _approvalQueue = approvalQueue ?? throw new ArgumentNullException(nameof(approvalQueue));
        _broadcaster = broadcaster ?? throw new ArgumentNullException(nameof(broadcaster));
        _evaluator = evaluator ?? throw new ArgumentNullException(nameof(evaluator));
        _pipeOptions = options.Value.NamedPipe;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _ruleCache = ruleCache;
        _auditChannel = auditChannel;
    }

    public async Task<ToolDecisionResponse> EvaluateToolCallAsync(
        ToolEvaluateRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var callId = string.IsNullOrWhiteSpace(request.CallId)
            ? Guid.NewGuid().ToString("N")
            : request.CallId.Trim();
        var rawTool = string.IsNullOrWhiteSpace(request.Tool) ? "unknown_tool" : request.Tool.Trim();
        var rawArgs = request.ArgumentsSummary ?? request.ArgumentsJson ?? string.Empty;

        var snapshot = _ruleCache?.Current;
        if ((snapshot?.IsTamperedDenyAll ?? false) || _guardrailStore.IsTamperedDenyAll)
        {
            const string tamperRule = "Deny-All Lockdown (Guardrail Integrity Tamper Detected)";
            var reason = snapshot?.IntegrityError ?? _guardrailStore.IntegrityError ?? "Guardrail vault integrity check failed.";

            await RecordAndBroadcastAsync(
                workspaceId: "tamper-lockdown",
                agentId: string.IsNullOrWhiteSpace(request.AgentId) ? null : request.AgentId.Trim(),
                agentName: string.IsNullOrWhiteSpace(request.AgentId) ? "Unknown Agent" : request.AgentId.Trim(),
                projectName: "Lockdown",
                rawTool: rawTool,
                argumentsDisplay: string.IsNullOrWhiteSpace(rawArgs) ? "{}" : rawArgs,
                decision: TelemetryDecision.Blocked,
                isFromAskPrompt: false,
                triggeredRule: tamperRule,
                argumentLabel: "Blocked Tool Argument (Tamper Lockdown)",
                ct: ct).ConfigureAwait(false);

            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Block",
                TelemetryDecision: TelemetryDecision.Blocked,
                IsFromAskPrompt: false,
                Reason: reason,
                TriggeredRule: tamperRule,
                ArgumentLabel: "Blocked Tool Argument (Tamper Lockdown)");
        }

        (ProjectWorkspace Workspace, AgentConfig Agent)? found = null;
        if (snapshot is not null && !string.IsNullOrWhiteSpace(request.AgentId))
        {
            if (snapshot.AgentsById.TryGetValue(request.AgentId.Trim(), out var compiled))
            {
                found = (compiled.Workspace, compiled.Agent);
            }
            else if (snapshot.Version == 0)
            {
                // Snapshot not loaded yet; warm once and fall back cleanly.
                found = _guardrailStore.FindAgent(request.AgentId);
            }
        }
        else if (!string.IsNullOrWhiteSpace(request.AgentId))
        {
            found = _guardrailStore.FindAgent(request.AgentId);
        }

        if (found is null && !string.IsNullOrWhiteSpace(request.WorkspacePath))
        {
            var matchedWorkspace = FindWorkspaceByPath(snapshot, request.WorkspacePath);
            if (matchedWorkspace is not null)
            {
                found = (matchedWorkspace, BuildRuntimeWorkspaceAgent(matchedWorkspace, request.AgentId, request.AgentName));
            }
        }

        if (found is null)
        {
            const string unregisteredReason = "Unregistered agent profile";
            const string unregisteredRule = "Unregistered Agent Profile (Fail-Closed)";
            const string unregisteredLabel = "Blocked Unregistered Agent";

            await RecordAndBroadcastAsync(
                workspaceId: "unknown",
                agentId: string.IsNullOrWhiteSpace(request.AgentId) ? null : request.AgentId.Trim(),
                agentName: string.IsNullOrWhiteSpace(request.AgentName)
                    ? (string.IsNullOrWhiteSpace(request.AgentId) ? "Unknown Agent" : request.AgentId.Trim())
                    : request.AgentName.Trim(),
                projectName: "Unknown",
                rawTool: rawTool,
                argumentsDisplay: string.IsNullOrWhiteSpace(rawArgs) ? "{}" : rawArgs,
                decision: TelemetryDecision.Blocked,
                isFromAskPrompt: false,
                triggeredRule: unregisteredRule,
                argumentLabel: unregisteredLabel,
                ct: ct).ConfigureAwait(false);

            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Block",
                TelemetryDecision: TelemetryDecision.Blocked,
                IsFromAskPrompt: false,
                Reason: unregisteredReason,
                TriggeredRule: unregisteredRule,
                ArgumentLabel: unregisteredLabel);
        }

        var (workspace, agent) = found.Value;

        if (!workspace.IsGuardAttached || !agent.GuardAttached)
        {
            var canonicalTool = HardenedPolicyEvaluator.NormalizeCanonicalTool(rawTool);
            var extracted = HardenedPolicyEvaluator.ExtractArguments(canonicalTool, request.ArgumentsJson);
            var displayArgs = !string.IsNullOrWhiteSpace(request.ArgumentsSummary)
                ? request.ArgumentsSummary.Trim()
                : extracted.Count > 0
                    ? string.Join(", ", extracted)
                    : string.IsNullOrWhiteSpace(request.ArgumentsJson) ? "{}" : request.ArgumentsJson.Trim();

            var bypassRule = !workspace.IsGuardAttached
                ? "Guard Detached (Workspace Guard Bypassed)"
                : "Guard Bypassed (Agent Guard Detached)";

            await RecordAndBroadcastAsync(
                workspaceId: workspace.Id,
                agentId: agent.Id,
                agentName: agent.Name,
                projectName: workspace.Name,
                rawTool: rawTool,
                argumentsDisplay: displayArgs,
                decision: TelemetryDecision.Allowed,
                isFromAskPrompt: false,
                triggeredRule: bypassRule,
                argumentLabel: "Tool Arguments",
                ct: ct).ConfigureAwait(false);

            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Allow",
                TelemetryDecision: TelemetryDecision.Allowed,
                IsFromAskPrompt: false,
                Reason: "Guard Bypassed",
                TriggeredRule: bypassRule,
                ArgumentLabel: "Tool Arguments");
        }

        var now = DateTimeOffset.UtcNow;
        var approvedTools = await _sessionApprovals.GetApprovedToolsAsync(agent.Id, now, ct).ConfigureAwait(false);
        var sessionApprovedKeys = new HashSet<string>(
            approvedTools.Select(t => $"{agent.Id}:{t}"),
            StringComparer.OrdinalIgnoreCase);

        var outcome = _evaluator.Evaluate(
            workspace,
            agent,
            rawTool,
            request.ArgumentsJson ?? string.Empty,
            request.ArgumentsSummary,
            sessionApprovedKeys,
            suppressShellBasicRuleInheritance: request.SuppressShellBasicRuleInheritance);

        if (request.SuppressUnconfiguredAskPrompt &&
            outcome.RequiresPrompt &&
            !HasCustomizedAskPermission(agent, outcome.CanonicalTool))
        {
            outcome = outcome with
            {
                RequiresPrompt = false,
                Decision = TelemetryDecision.Allowed,
                TriggeredRule = "Uncustomized Child Shell Baseline (No Background Prompt)"
            };
        }

        if (!outcome.RequiresPrompt)
        {
            bool allowed = outcome.Decision != TelemetryDecision.Blocked;
            await RecordAndBroadcastAsync(
                workspaceId: workspace.Id,
                agentId: agent.Id,
                agentName: agent.Name,
                projectName: workspace.Name,
                rawTool: outcome.RawTool,
                argumentsDisplay: outcome.ArgumentsDisplay,
                decision: outcome.Decision,
                isFromAskPrompt: false,
                triggeredRule: outcome.TriggeredRule,
                argumentLabel: outcome.ArgumentLabel,
                ct: ct).ConfigureAwait(false);

            return new ToolDecisionResponse(
                CallId: callId,
                Decision: allowed ? "Allow" : "Block",
                TelemetryDecision: outcome.Decision,
                IsFromAskPrompt: false,
                Reason: outcome.TriggeredRule,
                TriggeredRule: outcome.TriggeredRule,
                ArgumentLabel: outcome.ArgumentLabel);
        }

        // Escalate Ask policy to interactive approval queue
        var createdUtc = DateTimeOffset.UtcNow;
        var pendingDto = new PendingApprovalDto(
            Id: $"pending-{Guid.NewGuid():N}"[..20],
            ProjectName: workspace.Name,
            AgentName: agent.Name,
            AgentId: agent.Id,
            WorkspaceId: workspace.Id,
            Tool: outcome.RawTool,
            Arguments: outcome.ArgumentsDisplay,
            TriggeredRule: outcome.TriggeredRule,
            CreatedUtc: createdUtc,
            ExpiresUtc: createdUtc.AddSeconds(Math.Clamp(_pipeOptions.ApprovalTimeoutSeconds, 1, 3600)));

        var approvalOutcome = await _approvalQueue.RequestApprovalAsync(pendingDto, ct).ConfigureAwait(false);
        var finalTelemetryDecision = approvalOutcome.Approved ? TelemetryDecision.Approved : TelemetryDecision.Blocked;

        await RecordAndBroadcastAsync(
            workspaceId: workspace.Id,
            agentId: agent.Id,
            agentName: agent.Name,
            projectName: workspace.Name,
            rawTool: outcome.RawTool,
            argumentsDisplay: outcome.ArgumentsDisplay,
            decision: finalTelemetryDecision,
            isFromAskPrompt: approvalOutcome.IsFromAskPrompt,
            triggeredRule: approvalOutcome.TriggeredRule,
            argumentLabel: approvalOutcome.ArgumentLabel,
            ct: ct).ConfigureAwait(false);

        return new ToolDecisionResponse(
            CallId: callId,
            Decision: approvalOutcome.Approved ? "Allow" : "Block",
            TelemetryDecision: finalTelemetryDecision,
            IsFromAskPrompt: approvalOutcome.IsFromAskPrompt,
            Reason: approvalOutcome.Reason,
            TriggeredRule: approvalOutcome.TriggeredRule,
            ArgumentLabel: approvalOutcome.ArgumentLabel);
    }

    private async Task RecordAndBroadcastAsync(
        string workspaceId,
        string? agentId,
        string agentName,
        string projectName,
        string rawTool,
        string argumentsDisplay,
        TelemetryDecision decision,
        bool isFromAskPrompt,
        string triggeredRule,
        string argumentLabel,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var record = new TelemetryCallRecord(
            Id: $"call-{Guid.NewGuid():N}"[..20],
            TimestampUtc: now,
            Decision: decision,
            IsFromAskPrompt: isFromAskPrompt,
            WorkspaceId: workspaceId,
            AgentId: agentId,
            AgentName: agentName,
            ProjectName: projectName,
            Tool: rawTool,
            Arguments: argumentsDisplay,
            TriggeredRule: triggeredRule,
            ArgumentLabel: argumentLabel);

        if (_auditChannel is not null)
        {
            if (!_auditChannel.TryEnqueue(record))
            {
                await _auditChannel.EnqueueAsync(record, ct).ConfigureAwait(false);
            }
        }
        else
        {
            await _telemetryRepository.InsertAsync(record, ct).ConfigureAwait(false);
        }

        var dto = TelemetryMapper.ToDto(record, now);
        try
        {
            await _broadcaster.BroadcastAsync(IpcMessageTypes.VerdictRecorded, dto, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to broadcast verdict.recorded for call {CallId}.", record.Id);
        }
    }

    private static bool HasCustomizedAskPermission(AgentConfig agent, string canonicalTool) =>
        agent.Permissions.Any(p =>
            p.IsCustomized &&
            p.Decision == PolicyRuleDecision.Ask &&
            string.Equals(ToolActionMapper.NormalizeTool(p.Tool), canonicalTool, StringComparison.OrdinalIgnoreCase));

    private ProjectWorkspace? FindWorkspaceByPath(RuleCacheSnapshot? snapshot, string workspacePath)
    {
        var normalizedCandidate = PolicyEngine.NormalizeWindowsPath(workspacePath);
        if (string.IsNullOrWhiteSpace(normalizedCandidate))
        {
            return null;
        }

        if (snapshot is not null)
        {
            if (snapshot.WorkspacesByCanonicalPathMap.TryGetValue(normalizedCandidate, out var exact))
            {
                return exact;
            }

            foreach (var ws in snapshot.Workspaces)
            {
                if (IsPathInsideOrEqual(normalizedCandidate, ws.Path))
                {
                    return ws;
                }
            }

            if (snapshot.Version > 0)
            {
                return null;
            }
        }

        foreach (var ws in _guardrailStore.LoadAllWorkspaces())
        {
            if (IsPathInsideOrEqual(normalizedCandidate, ws.Path))
            {
                return ws;
            }
        }

        return null;
    }

    private static bool IsPathInsideOrEqual(string normalizedCandidate, string? workspacePath)
    {
        if (string.IsNullOrWhiteSpace(workspacePath))
        {
            return false;
        }

        var normalizedRoot = PolicyEngine.NormalizeWindowsPath(workspacePath);
        if (string.IsNullOrWhiteSpace(normalizedRoot))
        {
            return false;
        }

        return string.Equals(normalizedCandidate, normalizedRoot, StringComparison.OrdinalIgnoreCase)
            || normalizedCandidate.StartsWith($"{normalizedRoot}\\", StringComparison.OrdinalIgnoreCase);
    }

    private static AgentConfig BuildRuntimeWorkspaceAgent(
        ProjectWorkspace workspace,
        string? agentId,
        string? agentName)
    {
        var trimmedName = string.IsNullOrWhiteSpace(agentName) ? null : agentName.Trim();
        var trimmedId = string.IsNullOrWhiteSpace(agentId) ? null : agentId.Trim();

        if (!string.IsNullOrWhiteSpace(trimmedName) || !string.IsNullOrWhiteSpace(trimmedId))
        {
            var configuredMatch = workspace.Agents.FirstOrDefault(a =>
                (!string.IsNullOrWhiteSpace(trimmedId) && string.Equals(a.Id, trimmedId, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(trimmedName) &&
                 (string.Equals(a.Name, trimmedName, StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(a.ShortName, trimmedName, StringComparison.OrdinalIgnoreCase))));
            if (configuredMatch is not null)
            {
                return configuredMatch;
            }
        }

        var effectiveName = trimmedName ?? trimmedId ?? "Workspace Agent";
        var effectiveId = trimmedId ?? $"runtime-{workspace.Id}";
        var root = string.IsNullOrWhiteSpace(workspace.Path)
            ? string.Empty
            : workspace.Path.Trim().Replace('/', '\\').TrimEnd('\\');

        var synthetic = new AgentConfig
        {
            Id = effectiveId,
            Name = effectiveName,
            ShortName = effectiveName.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? effectiveName,
            ProjectId = workspace.Id,
            ProjectName = workspace.Name,
            WorkspacePath = workspace.Path,
            GuardAttached = true,
            Connected = true
        };

        if (!string.IsNullOrWhiteSpace(root))
        {
            synthetic.PathJailPatterns.Add($@"{root}\**");
        }

        return synthetic;
    }
}
