using System.Text.Json;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Ipc;

public sealed class IpcRequestRouter
{
    private readonly IPolicyEvaluationService _policyEvaluation;
    private readonly IApprovalQueueService _approvalQueue;
    private readonly IWorkspacePolicyService _workspacePolicy;
    private readonly IProxyLifecycleService _proxyLifecycle;
    private readonly ITelemetryQueryService _telemetryQuery;
    private readonly IIpcSubscriberRegistry _subscriberRegistry;
    private readonly ILogger<IpcRequestRouter> _logger;
    private readonly IAgentDiscoveryService? _discoveryService;
    private readonly ICliExecutionGuardService? _cliExecutionGuard;
    private readonly KernelProcessGraphService? _processGraph;
    private readonly IRuleSnapshotCache? _ruleCache;
    private readonly IWorkspaceGuardrailStore? _guardrailStore;
    private readonly StartupRegistrationService? _startupService;
    private readonly IHostApplicationLifetime? _hostLifetime;
    private readonly DaemonShutdownCoordinator? _shutdownCoordinator;
    private readonly AgentDiscoveryWorker? _discoveryWorker;

    public IpcRequestRouter(
        IPolicyEvaluationService policyEvaluation,
        IApprovalQueueService approvalQueue,
        IWorkspacePolicyService workspacePolicy,
        IProxyLifecycleService proxyLifecycle,
        ITelemetryQueryService telemetryQuery,
        IIpcSubscriberRegistry subscriberRegistry,
        ILogger<IpcRequestRouter> logger,
        IAgentDiscoveryService? discoveryService = null,
        ICliExecutionGuardService? cliExecutionGuard = null,
        KernelProcessGraphService? processGraph = null,
        IRuleSnapshotCache? ruleCache = null,
        IWorkspaceGuardrailStore? guardrailStore = null,
        StartupRegistrationService? startupService = null,
        IHostApplicationLifetime? hostLifetime = null,
        DaemonShutdownCoordinator? shutdownCoordinator = null,
        AgentDiscoveryWorker? discoveryWorker = null)
    {
        _policyEvaluation = policyEvaluation ?? throw new ArgumentNullException(nameof(policyEvaluation));
        _approvalQueue = approvalQueue ?? throw new ArgumentNullException(nameof(approvalQueue));
        _workspacePolicy = workspacePolicy ?? throw new ArgumentNullException(nameof(workspacePolicy));
        _proxyLifecycle = proxyLifecycle ?? throw new ArgumentNullException(nameof(proxyLifecycle));
        _telemetryQuery = telemetryQuery ?? throw new ArgumentNullException(nameof(telemetryQuery));
        _subscriberRegistry = subscriberRegistry ?? throw new ArgumentNullException(nameof(subscriberRegistry));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _discoveryService = discoveryService;
        _cliExecutionGuard = cliExecutionGuard;
        _processGraph = processGraph;
        _ruleCache = ruleCache;
        _guardrailStore = guardrailStore;
        _startupService = startupService;
        _hostLifetime = hostLifetime;
        _shutdownCoordinator = shutdownCoordinator;
        _discoveryWorker = discoveryWorker;
    }

    public Task<IpcEnvelope> RouteAsync(
        string connectionId,
        NdjsonPipeStream pipeStream,
        IpcEnvelope request,
        CancellationToken ct = default) =>
        RouteAsync(connectionId, pipeStream, request, PipeCallerTrustLevel.TrustedControl, ct);

    public async Task<IpcEnvelope> RouteAsync(
        string connectionId,
        NdjsonPipeStream pipeStream,
        IpcEnvelope request,
        PipeCallerTrustLevel callerTrustLevel,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!NamedPipeCallerVerifier.IsRouteAuthorized(callerTrustLevel, request.Type))
        {
            _logger.LogWarning(
                "Blocked unauthorized IPC route '{MessageType}' on {ConnectionId} for caller trust level {TrustLevel}.",
                request.Type,
                connectionId,
                callerTrustLevel);
            return IpcEnvelope.CreateReply(
                request.Id,
                IpcMessageTypes.Ack,
                new IpcAckResponse(
                    false,
                    $"UnauthorizedCaller: trust level '{callerTrustLevel}' cannot invoke '{request.Type}'."));
        }

        try
        {
            switch (request.Type)
            {
                case IpcMessageTypes.ProxyRegister:
                {
                    var payload = request.DeserializePayload<ProxyRegisterRequest>();
                    if (payload is null)
                    {
                        return IpcEnvelope.CreateReply(
                            request.Id,
                            IpcMessageTypes.ProxyRegistered,
                            new ProxyRegisterResponse(false, null, string.Empty, Error: "Invalid proxy.register payload."));
                    }

                    var response = await _proxyLifecycle.RegisterProxyAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.ProxyRegistered, response);
                }

                case IpcMessageTypes.ProxyHeartbeat:
                {
                    var payload = request.DeserializePayload<ProxyHeartbeatRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid proxy.heartbeat payload.")
                        : await _proxyLifecycle.HeartbeatAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.ProxyUnregister:
                {
                    var payload = request.DeserializePayload<ProxyUnregisterRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid proxy.unregister payload.")
                        : await _proxyLifecycle.UnregisterProxyAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.ToolEvaluate:
                {
                    var payload = request.DeserializePayload<ToolEvaluateRequest>();
                    if (payload is null)
                    {
                        return IpcEnvelope.CreateReply(
                            request.Id,
                            IpcMessageTypes.ToolDecision,
                            new ToolDecisionResponse(
                                CallId: request.Id,
                                Decision: "Block",
                                TelemetryDecision: TelemetryDecision.Blocked,
                                IsFromAskPrompt: false,
                                Reason: "Malformed tool.evaluate payload (fail-closed).",
                                TriggeredRule: "Malformed IPC Request (Fail-Closed)",
                                ArgumentLabel: "Blocked Tool Argument"));
                    }

                    var decision = await _policyEvaluation.EvaluateToolCallAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.ToolDecision, decision);
                }

                case IpcMessageTypes.PolicyEvaluateHook:
                {
                    var payload = request.DeserializePayload<PolicyHookEvaluateRequest>();
                    var decision = await HandleEvaluateHookAsync(request.Id, payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.ToolDecision, decision);
                }

                case IpcMessageTypes.ConsoleSubscribe:
                {
                    _ = request.DeserializePayload<ConsoleSubscribeRequest>();
                    _subscriberRegistry.RegisterSubscriber(connectionId, pipeStream);
                    var snapshot = await _workspacePolicy.GetStateSnapshotAsync(ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.StateSnapshot, snapshot);
                }

                case IpcMessageTypes.ApprovalResolve:
                {
                    var payload = request.DeserializePayload<ApprovalResolveRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid approval.resolve payload.")
                        : await _approvalQueue.ResolveAsync(payload.RequestId, payload.Outcome, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.ProxyKill:
                {
                    var payload = request.DeserializePayload<ProxyKillRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid proxy.kill payload.")
                        : await _proxyLifecycle.KillProxyAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.ProxyRestartAll:
                {
                    var ack = await _proxyLifecycle.RestartAllProxiesAsync(ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.WorkspaceRegister:
                {
                    var payload = request.DeserializePayload<WorkspaceRegisterRequest>();
                    var response = payload is null
                        ? new WorkspaceMutationResponse(false, Error: "Invalid workspace.register payload.")
                        : await _workspacePolicy.RegisterWorkspaceAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceRegistered, response);
                }

                case IpcMessageTypes.WorkspaceDelete:
                {
                    var payload = request.DeserializePayload<WorkspaceDeleteRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid workspace.delete payload.")
                        : await _workspacePolicy.DeleteWorkspaceAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.WorkspaceToggleGuard:
                {
                    var payload = request.DeserializePayload<WorkspaceToggleGuardRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid workspace.toggle_guard payload.")
                        : await _workspacePolicy.ToggleWorkspaceGuardAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.WorkspacesSetGuardAttached:
                {
                    var payload = request.DeserializePayload<WorkspaceSetGuardAttachedRequest>();
                    var response = payload is null
                        ? new WorkspaceMutationResponse(false, Error: "Invalid workspaces/set-guard-attached payload.")
                        : await _workspacePolicy.SetWorkspaceGuardAttachedAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceRegistered, response);
                }

                case IpcMessageTypes.WorkspacesUpdateBasicRules:
                {
                    var payload = request.DeserializePayload<WorkspaceUpdateBasicRulesRequest>();
                    var response = payload is null
                        ? new WorkspaceMutationResponse(false, Error: "Invalid workspaces/update-basic-rules payload.")
                        : await _workspacePolicy.UpdateWorkspaceBasicRulesAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceRegistered, response);
                }

                case IpcMessageTypes.AgentAdd:
                {
                    var payload = request.DeserializePayload<AgentAddRequest>();
                    var response = payload is null
                        ? new AgentMutationResponse(false, Error: "Invalid agent.add payload.")
                        : await _workspacePolicy.AddAgentAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.AgentAdded, response);
                }

                case IpcMessageTypes.AgentDelete:
                {
                    var payload = request.DeserializePayload<AgentDeleteRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid agent.delete payload.")
                        : await _workspacePolicy.DeleteAgentAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.AgentUpdateRules:
                {
                    var payload = request.DeserializePayload<AgentUpdateRulesRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid agent.update_rules payload.")
                        : await _workspacePolicy.UpdateAgentRulesAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.AgentApplySafePreset:
                {
                    var payload = request.DeserializePayload<AgentApplySafePresetRequest>();
                    var response = payload is null
                        ? new WorkspaceMutationResponse(false, Error: "Invalid agent/apply-safe-preset payload.")
                        : await _workspacePolicy.ApplySafePresetAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceRegistered, response);
                }

                case IpcMessageTypes.TelemetryQuery:
                {
                    var payload = request.DeserializePayload<TelemetryQueryRequest>()
                        ?? new TelemetryQueryRequest(TelemetryFilter.All, null, 200);
                    var response = await _telemetryQuery.QueryAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.TelemetryList, response);
                }

                case IpcMessageTypes.AgentsListDetected:
                {
                    var req = request.DeserializePayload<AgentsListDetectedRequest>();
                    bool forceScan = req?.ForceScan == true;
                    var snapshot = _discoveryService is null
                        ? new DetectedAgentsSnapshotDto(Array.Empty<DetectedAgentDto>(), Array.Empty<DetectedWorkspaceSuggestionDto>(), DateTimeOffset.UtcNow)
                        : forceScan || !_discoveryService.HasCompletedInitialScan
                            ? await _discoveryService.ScanAsync(ct).ConfigureAwait(false)
                            : _discoveryService.GetCachedSnapshot();
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.DetectedAgentsList, snapshot);
                }

                case IpcMessageTypes.AgentsGuard:
                {
                    var payload = request.DeserializePayload<AgentGuardRequest>();
                    var response = payload is null
                        ? new WorkspaceMutationResponse(false, Error: "Invalid agents/guard payload.")
                        : await _workspacePolicy.GuardDetectedAgentAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceRegistered, response);
                }

                case IpcMessageTypes.WorkspaceAutoGuard:
                {
                    var payload = request.DeserializePayload<WorkspaceAutoGuardRequest>();
                    var response = payload is null
                        ? new WorkspaceMutationResponse(false, Error: "Invalid workspace/auto-guard payload.")
                        : await _workspacePolicy.AutoGuardWorkspaceAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceRegistered, response);
                }

                case IpcMessageTypes.WorkspaceMcpConfig:
                {
                    var payload = request.DeserializePayload<McpWrapperConfigRequest>() ?? new McpWrapperConfigRequest();
                    var response = await _workspacePolicy.GenerateMcpWrapperConfigAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.WorkspaceMcpConfigResult, response);
                }

                case IpcMessageTypes.CliGuardGetMode:
                {
                    var state = _cliExecutionGuard?.GetModeState()
                        ?? new CliExecutionModeStateDto(CliExecutionMode.Allow, DateTimeOffset.UtcNow, Array.Empty<CliApprovalPromptDto>());
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.CliGuardModeState, state);
                }

                case IpcMessageTypes.CliGuardSetMode:
                {
                    if (_cliExecutionGuard is null)
                    {
                        return IpcEnvelope.CreateReply(
                            request.Id,
                            IpcMessageTypes.CliGuardModeState,
                            new CliExecutionModeStateDto(CliExecutionMode.Allow, DateTimeOffset.UtcNow, Array.Empty<CliApprovalPromptDto>()));
                    }

                    var payload = request.DeserializePayload<SetCliExecutionModeRequest>()
                        ?? new SetCliExecutionModeRequest(CliExecutionMode.Allow);
                    var state = await _cliExecutionGuard.SetModeAsync(payload.Mode, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.CliGuardModeState, state);
                }

                case IpcMessageTypes.CliGuardDecide:
                {
                    if (_cliExecutionGuard is null)
                    {
                        return IpcEnvelope.CreateReply(
                            request.Id,
                            IpcMessageTypes.Ack,
                            new IpcAckResponse(false, "CLI execution guard service is unavailable."));
                    }

                    var payload = request.DeserializePayload<CliApprovalDecisionRequest>();
                    var ack = payload is null
                        ? new IpcAckResponse(false, "Invalid cli-guard/decide payload.")
                        : await _cliExecutionGuard.DecideAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.Ack, ack);
                }

                case IpcMessageTypes.CliGuardPreLaunch:
                {
                    if (_cliExecutionGuard is null)
                    {
                        return IpcEnvelope.CreateReply(
                            request.Id,
                            IpcMessageTypes.CliGuardPreLaunchResult,
                            new CliPreLaunchResponse(true, "CLI execution guard service is unavailable."));
                    }

                    var payload = request.DeserializePayload<CliPreLaunchRequest>();
                    var response = payload is null
                        ? new CliPreLaunchResponse(
                            Allow: false,
                            Reason: "invalid_payload",
                            TerminalErrorMessage: "[AegisX Guardrail] Blocked: invalid cli-guard/pre-launch payload.")
                        : await _cliExecutionGuard.EvaluatePreLaunchAsync(payload, ct).ConfigureAwait(false);
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.CliGuardPreLaunchResult, response);
                }

                case IpcMessageTypes.TrayGetState:
                {
                    bool enabled = _startupService?.IsEnabled() ?? false;
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.TrayState, new TrayStateDto(enabled));
                }

                case IpcMessageTypes.TraySetStartup:
                {
                    var payload = request.DeserializePayload<TraySetStartupRequest>();
                    if (payload is not null && _startupService is not null)
                    {
                        _ = _startupService.SetEnabled(payload.Enable);
                    }

                    bool enabled = _startupService?.IsEnabled() ?? false;
                    return IpcEnvelope.CreateReply(request.Id, IpcMessageTypes.TrayState, new TrayStateDto(enabled));
                }

                case IpcMessageTypes.DaemonShutdown:
                case IpcMessageTypes.TrayShutdownDaemon:
                {
                    // Halt CLI policy prompts, 30s timers, and discovery sweeps FIRST before clearing NTFS ACEs.
                    _cliExecutionGuard?.BeginShutdown();
                    _discoveryWorker?.StopForShutdown();

                    if (_shutdownCoordinator is not null)
                    {
                        await _shutdownCoordinator.ExecuteCleanShutdownAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        await _workspacePolicy.CancelAndDrainPendingWorkspaceSyncsAsync(CancellationToken.None)
                            .ConfigureAwait(false);
                    }

                    if (_hostLifetime is not null)
                    {
                        var lifetime = _hostLifetime;
                        _ = Task.Run(async () =>
                        {
                            await Task.Delay(75, CancellationToken.None).ConfigureAwait(false);
                            try
                            {
                                lifetime.StopApplication();
                            }
                            catch
                            {
                            }

                            await Task.Delay(300, CancellationToken.None).ConfigureAwait(false);
                            Environment.Exit(0);
                        });
                    }

                    return IpcEnvelope.CreateReply(
                        request.Id,
                        IpcMessageTypes.Ack,
                        new IpcAckResponse(true, "Stopping AegisX Daemon."));
                }

                default:
                    return IpcEnvelope.CreateReply(
                        request.Id,
                        IpcMessageTypes.Ack,
                        new IpcAckResponse(false, $"Unknown message type '{request.Type}'."));
            }
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to deserialize payload for IPC message {Type} ({Id}).", request.Type, request.Id);

            if (string.Equals(request.Type, IpcMessageTypes.ToolEvaluate, StringComparison.Ordinal) ||
                string.Equals(request.Type, IpcMessageTypes.PolicyEvaluateHook, StringComparison.Ordinal))
            {
                return IpcEnvelope.CreateReply(
                    request.Id,
                    IpcMessageTypes.ToolDecision,
                    new ToolDecisionResponse(
                        CallId: request.Id,
                        Decision: "Block",
                        TelemetryDecision: TelemetryDecision.Blocked,
                        IsFromAskPrompt: false,
                        Reason: "Invalid JSON payload for tool evaluation (fail-closed).",
                        TriggeredRule: "Malformed IPC Request (Fail-Closed)",
                        ArgumentLabel: "Blocked Tool Argument"));
            }

            return IpcEnvelope.CreateReply(
                request.Id,
                IpcMessageTypes.Ack,
                new IpcAckResponse(false, $"Invalid JSON payload for '{request.Type}'."));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error while processing IPC message {Type} ({Id}).", request.Type, request.Id);

            if (string.Equals(request.Type, IpcMessageTypes.ToolEvaluate, StringComparison.Ordinal) ||
                string.Equals(request.Type, IpcMessageTypes.PolicyEvaluateHook, StringComparison.Ordinal))
            {
                return IpcEnvelope.CreateReply(
                    request.Id,
                    IpcMessageTypes.ToolDecision,
                    new ToolDecisionResponse(
                        CallId: request.Id,
                        Decision: "Block",
                        TelemetryDecision: TelemetryDecision.Blocked,
                        IsFromAskPrompt: false,
                        Reason: $"Internal daemon evaluation error (fail-closed): {ex.Message}",
                        TriggeredRule: "Internal Daemon Error (Fail-Closed)",
                        ArgumentLabel: "Blocked Tool Argument"));
            }

            return IpcEnvelope.CreateReply(
                request.Id,
                IpcMessageTypes.Ack,
                new IpcAckResponse(false, $"Internal daemon error: {ex.Message}"));
        }
    }

    private async Task<ToolDecisionResponse> HandleEvaluateHookAsync(
        string callId,
        PolicyHookEvaluateRequest? payload,
        CancellationToken ct)
    {
        if (payload is null)
        {
            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Block",
                TelemetryDecision: TelemetryDecision.Blocked,
                IsFromAskPrompt: false,
                Reason: "Malformed policy/evaluate-hook payload (fail-closed).",
                TriggeredRule: "Malformed IPC Request (Fail-Closed)",
                ArgumentLabel: "Blocked Tool Argument");
        }

        DetectedAgentDto? matchedAgent = null;

        // Optional subtree match ONLY enriches per-agent identity/custom overrides; never fail-open when HookPid is absent/uncached.
        if (_discoveryService is not null && _processGraph is not null && payload.HookPid > 4)
        {
            var snapshot = _discoveryService.GetCachedSnapshot();
            var agentByPid = BuildActiveAgentPidMap(snapshot);
            if (agentByPid.Count > 0 &&
                _processGraph.IsAgentSubtreeProcess(
                    payload.HookPid,
                    agentByPid.Keys.ToArray(),
                    out int matchedPid,
                    initialParentPidHint: payload.ParentPidHint))
            {
                agentByPid.TryGetValue(matchedPid, out matchedAgent);
            }
        }

        var canonicalTool = ToolActionMapper.NormalizeTool(payload.ToolName);
        var candidatePaths = new List<string>();
        if (payload.TargetPaths is not null)
        {
            foreach (var p in payload.TargetPaths)
            {
                if (!string.IsNullOrWhiteSpace(p))
                {
                    candidatePaths.Add(p.Trim());
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(payload.ArgumentsJson))
        {
            foreach (var extractedArg in HardenedPolicyEvaluator.ExtractArguments(canonicalTool, payload.ArgumentsJson))
            {
                if (!string.IsNullOrWhiteSpace(extractedArg))
                {
                    candidatePaths.Add(extractedArg.Trim());
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(payload.WorkingDirectory))
        {
            candidatePaths.Add(payload.WorkingDirectory.Trim());
        }

        var matchedWorkspaces = new List<ProjectWorkspace>();
        var seenWsIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var candidatePath in candidatePaths)
        {
            var ws = ResolveGuardedWorkspace(candidatePath, matchedWorkspaceId: null);
            if (ws is not null && seenWsIds.Add(ws.Id))
            {
                matchedWorkspaces.Add(ws);
            }
        }

        if (matchedWorkspaces.Count == 0 && matchedAgent is not null)
        {
            var fallbackPath = matchedAgent.WorkingDirectory ?? matchedAgent.ProjectPath;
            var fallbackWs = ResolveGuardedWorkspace(fallbackPath, matchedAgent.MatchedWorkspaceId);
            if (fallbackWs is not null && seenWsIds.Add(fallbackWs.Id))
            {
                matchedWorkspaces.Add(fallbackWs);
            }
        }

        var guardedWorkspaces = matchedWorkspaces.Where(w => w.EffectiveGuardAttached).ToList();
        if (guardedWorkspaces.Count == 0)
        {
            bool anyMatchedButDetached = matchedWorkspaces.Count > 0;
            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Allow",
                TelemetryDecision: TelemetryDecision.Allowed,
                IsFromAskPrompt: false,
                Reason: anyMatchedButDetached
                    ? "Guard Detached (Workspace Guard Bypassed)"
                    : "Workspace is not registered under AegisX guardrails.",
                TriggeredRule: anyMatchedButDetached
                    ? "Guard Detached (Workspace Guard Bypassed)"
                    : "Unregistered Workspace Bypass",
                ArgumentLabel: "Hook Context");
        }

        if (canonicalTool == ToolActionMapper.PreInvocationTool)
        {
            ToolDecisionResponse? partialDirective = null;

            foreach (var matchedWorkspace in guardedWorkspaces)
            {
                var configuredAgent = HardenedPolicyEvaluator.FindConfiguredAgent(
                    matchedWorkspace,
                    matchedAgent?.MatchedAgentId,
                    matchedAgent?.Name ?? payload.AgentNameHint,
                    matchedAgent?.ProcessName ?? payload.HookSource);

                if (configuredAgent is not null && !configuredAgent.GuardAttached)
                {
                    continue;
                }

                var blockedLabels = HardenedPolicyEvaluator.GetBlockedBasicActionLabels(matchedWorkspace, configuredAgent);
                if (blockedLabels.Count >= ToolActionMapper.BasicRuleTools.Count)
                {
                    return new ToolDecisionResponse(
                        CallId: callId,
                        Decision: "Block",
                        TelemetryDecision: TelemetryDecision.Blocked,
                        IsFromAskPrompt: false,
                        Reason: ToolActionMapper.BuildPreInvocationTerminateMessage(matchedWorkspace.Path),
                        TriggeredRule: "PreInvocation Terminate (All Basic Rules Blocked)",
                        ArgumentLabel: "PreInvocation Workspace Guard");
                }

                if (blockedLabels.Count > 0 && partialDirective is null)
                {
                    var blockedActions = string.Join(", ", blockedLabels);
                    partialDirective = new ToolDecisionResponse(
                        CallId: callId,
                        Decision: "Block",
                        TelemetryDecision: TelemetryDecision.Blocked,
                        IsFromAskPrompt: false,
                        Reason: ToolActionMapper.BuildPreInvocationDirectiveMessage(blockedActions, matchedWorkspace.Path),
                        TriggeredRule: $"PreInvocation Directive ({blockedActions})",
                        ArgumentLabel: "PreInvocation Workspace Guard");
                }
            }

            if (partialDirective is not null)
            {
                return partialDirective;
            }

            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Allow",
                TelemetryDecision: TelemetryDecision.Allowed,
                IsFromAskPrompt: false,
                Reason: "Allowed by workspace policy.",
                TriggeredRule: "PreInvocation Allowed",
                ArgumentLabel: "Hook Context");
        }

        ToolDecisionResponse? lastDecision = null;
        foreach (var matchedWorkspace in guardedWorkspaces)
        {
            var configured = HardenedPolicyEvaluator.FindConfiguredAgent(
                matchedWorkspace,
                matchedAgent?.MatchedAgentId,
                matchedAgent?.Name ?? payload.AgentNameHint,
                matchedAgent?.ProcessName ?? payload.HookSource);
            var resolvedAgentId = configured?.Id ?? matchedAgent?.Id ?? $"runtime-{matchedWorkspace.Id}";

            var toolReq = new ToolEvaluateRequest(
                CallId: callId,
                AgentId: resolvedAgentId,
                Tool: string.IsNullOrWhiteSpace(payload.ToolName) ? "unknown_tool" : payload.ToolName.Trim(),
                ArgumentsJson: string.IsNullOrWhiteSpace(payload.ArgumentsJson) ? "{}" : payload.ArgumentsJson,
                ArgumentsSummary: payload.ArgumentsSummary,
                WorkspacePath: matchedWorkspace.Path,
                AgentName: configured?.Name ?? matchedAgent?.Name ?? payload.AgentNameHint ?? payload.HookSource);

            var decision = await _policyEvaluation.EvaluateToolCallAsync(toolReq, ct).ConfigureAwait(false);
            lastDecision = decision;

            if (string.Equals(decision.Decision, "Block", StringComparison.OrdinalIgnoreCase) ||
                decision.TelemetryDecision == TelemetryDecision.Blocked)
            {
                return decision;
            }
        }

        return lastDecision ?? new ToolDecisionResponse(
            CallId: callId,
            Decision: "Allow",
            TelemetryDecision: TelemetryDecision.Allowed,
            IsFromAskPrompt: false,
            Reason: "Allowed by workspace policy.",
            TriggeredRule: "Workspace Policy",
            ArgumentLabel: "Hook Context");
    }

    private static Dictionary<int, DetectedAgentDto> BuildActiveAgentPidMap(DetectedAgentsSnapshotDto snapshot)
    {
        var map = new Dictionary<int, DetectedAgentDto>();
        foreach (var agent in snapshot.Agents)
        {
            if (agent.Pid > 4 && agent.Pid != agent.ShellPid)
            {
                map[agent.Pid] = agent;
            }

            if (agent.ChildPids is not null)
            {
                foreach (var childPid in agent.ChildPids)
                {
                    if (childPid > 4 && childPid != agent.ShellPid)
                    {
                        map.TryAdd(childPid, agent);
                    }
                }
            }

            if (agent.McpChildPids is not null)
            {
                foreach (var mcpPid in agent.McpChildPids)
                {
                    if (mcpPid > 4 && mcpPid != agent.ShellPid)
                    {
                        map.TryAdd(mcpPid, agent);
                    }
                }
            }
        }

        return map;
    }

    private ProjectWorkspace? ResolveGuardedWorkspace(string? workingDirectory, string? matchedWorkspaceId)
    {
        var snapshot = _ruleCache?.Current;
        IReadOnlyList<ProjectWorkspace> workspaces;
        if (snapshot is not null && snapshot.Version > 0 && !snapshot.IsTamperedDenyAll)
        {
            workspaces = snapshot.Workspaces;
        }
        else
        {
            workspaces = _guardrailStore?.LoadAllWorkspaces() ?? Array.Empty<ProjectWorkspace>();
            WorkspacePathHierarchy.ApplyHierarchyMetadata(workspaces);
        }

        var pathMatch = WorkspacePathHierarchy.ResolveMostSpecificWorkspace(workspaces, workingDirectory);
        if (pathMatch is not null)
        {
            return pathMatch;
        }

        if (!string.IsNullOrWhiteSpace(matchedWorkspaceId))
        {
            return workspaces.FirstOrDefault(w =>
                string.Equals(w.Id, matchedWorkspaceId, StringComparison.OrdinalIgnoreCase));
        }

        return null;
    }
}
