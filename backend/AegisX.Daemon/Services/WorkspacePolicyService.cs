using System.Text.Json;
using System.Text.RegularExpressions;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Services;

public sealed class WorkspacePolicyService : IWorkspacePolicyService, IDisposable
{
    private static readonly JsonSerializerOptions SnippetJsonOptions = new() { WriteIndented = true };

    private readonly SemaphoreSlim _mutationLock = new(1, 1);
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly ITelemetryRepository _telemetryRepository;
    private readonly ISessionApprovalRepository _sessionApprovals;
    private readonly IActiveProxyRepository _proxyRepository;
    private readonly IProxyLifecycleService _proxyLifecycle;
    private readonly IApprovalQueueService _approvalQueue;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly AegisOptions _options;
    private readonly ILogger<WorkspacePolicyService> _logger;
    private readonly IRuleSnapshotCache? _ruleCache;
    private readonly IAgentDiscoveryService? _discoveryService;
    private readonly IWorkspaceBoundaryRepository? _boundaryRepository;
    private readonly McpConfigWrapperService? _mcpWrapper;
    private readonly WorkspaceClassFolderSyncService? _classFolderSync;
    private readonly IProjectFolderGuardWatcher? _folderGuardWatcher;
    private readonly ICliExecutionGuardService? _cliExecutionGuard;
    private readonly IWorkspaceOsGuard? _osGuard;
    private readonly IAgentShimService? _agentShimService;

    public WorkspacePolicyService(
        IWorkspaceGuardrailStore guardrailStore,
        ITelemetryRepository telemetryRepository,
        ISessionApprovalRepository sessionApprovals,
        IActiveProxyRepository proxyRepository,
        IProxyLifecycleService proxyLifecycle,
        IApprovalQueueService approvalQueue,
        IIpcEventBroadcaster broadcaster,
        IOptions<AegisOptions> options,
        ILogger<WorkspacePolicyService> logger,
        IRuleSnapshotCache? ruleCache = null,
        IAgentDiscoveryService? discoveryService = null,
        IWorkspaceBoundaryRepository? boundaryRepository = null,
        McpConfigWrapperService? mcpWrapper = null,
        IProjectFolderGuardWatcher? folderGuardWatcher = null,
        ICliExecutionGuardService? cliExecutionGuard = null,
        WorkspaceClassFolderSyncService? classFolderSync = null,
        IWorkspaceOsGuard? osGuard = null,
        IAgentShimService? agentShimService = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _telemetryRepository = telemetryRepository ?? throw new ArgumentNullException(nameof(telemetryRepository));
        _sessionApprovals = sessionApprovals ?? throw new ArgumentNullException(nameof(sessionApprovals));
        _proxyRepository = proxyRepository ?? throw new ArgumentNullException(nameof(proxyRepository));
        _proxyLifecycle = proxyLifecycle ?? throw new ArgumentNullException(nameof(proxyLifecycle));
        _approvalQueue = approvalQueue ?? throw new ArgumentNullException(nameof(approvalQueue));
        _broadcaster = broadcaster ?? throw new ArgumentNullException(nameof(broadcaster));
        _options = options.Value;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _ruleCache = ruleCache;
        _discoveryService = discoveryService;
        _boundaryRepository = boundaryRepository;
        _mcpWrapper = mcpWrapper;
        _classFolderSync = classFolderSync;
        _folderGuardWatcher = folderGuardWatcher;
        _cliExecutionGuard = cliExecutionGuard;
        _osGuard = osGuard;
        _agentShimService = agentShimService;
    }

    public async Task<StateSnapshotDto> GetStateSnapshotAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var workspaces = _guardrailStore.LoadAllWorkspaces();
        var activeProxies = await _proxyLifecycle.ListActiveProxiesAsync(ct).ConfigureAwait(false);
        var activeAgentIds = activeProxies.Select(p => p.AgentId).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var workspaceDtos = workspaces.Select(ws =>
        {
            var dto = ws.ToDto();
            var updatedAgents = dto.Agents
                .Select(a => a with { Connected = activeAgentIds.Contains(a.Id) })
                .ToList();
            return dto with { Agents = updatedAgents };
        }).ToList();

        var telemetryRecords = await _telemetryRepository.QueryAsync(TelemetryFilter.All, null, 200, ct).ConfigureAwait(false);
        var telemetryDtos = telemetryRecords.Select(r => TelemetryMapper.ToDto(r, now)).ToList();
        var pendingApprovals = _approvalQueue.GetPendingApprovals();
        var (allowed24h, blocked24h) = await _telemetryRepository.GetKpis24hAsync(now, ct).ConfigureAwait(false);

        var kpis = new DashboardKpisDto(
            GuardedFolders: workspaces.Count,
            ActiveGuardedProjects: workspaces.Count(w => w.IsGuardAttached),
            ActiveAgents: activeProxies.Count,
            Allowed24h: allowed24h,
            Blocked24h: blocked24h);

        var discoverySnapshot = _discoveryService?.GetCachedSnapshot();

        return new StateSnapshotDto(
            ServiceVersion: _options.ServiceVersion,
            PipeConnected: true,
            Workspaces: workspaceDtos,
            ActiveProxies: activeProxies,
            Telemetry: telemetryDtos,
            PendingApprovals: pendingApprovals,
            Kpis24h: kpis,
            DetectedAgents: discoverySnapshot?.Agents,
            WorkspaceSuggestions: discoverySnapshot?.WorkspaceSuggestions,
            CliExecutionModeState: _cliExecutionGuard?.GetModeState());
    }

    public async Task<WorkspaceMutationResponse> RegisterWorkspaceAsync(
        WorkspaceRegisterRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var trimmedName = (request.Name ?? string.Empty).Trim();
        var trimmedPath = (request.Path ?? string.Empty).Trim();
        var trimmedAgent = (request.InitialAgentName ?? string.Empty).Trim();

        if (string.IsNullOrEmpty(trimmedName))
        {
            return new WorkspaceMutationResponse(false, Error: "Project name is required.");
        }

        if (string.IsNullOrEmpty(trimmedPath) || string.Equals(trimmedPath, @"C:\Projects\", StringComparison.OrdinalIgnoreCase))
        {
            return new WorkspaceMutationResponse(
                false,
                Error: @"Enter a valid workspace directory path (e.g. C:\Projects\BillingWorker).");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        string? createdWorkspaceId = null;
        string? createdAgentId = null;
        string? createdWorkspacePath = null;
        try
        {
            var canonicalPath = CanonicalizeWorkspacePath(trimmedPath);
            createdWorkspacePath = canonicalPath;
            var normalizedCandidate = PolicyEngine.NormalizeWindowsPath(canonicalPath);
            var existing = _guardrailStore.LoadAllWorkspaces();
            if (existing.Any(w => string.Equals(PolicyEngine.NormalizeWindowsPath(w.Path), normalizedCandidate, StringComparison.Ordinal)))
            {
                return new WorkspaceMutationResponse(false, Error: "This workspace folder is already registered.");
            }

            var wsId = $"ws-{Guid.NewGuid():N}"[..15];
            var basicRules = ToolActionMapper.CreateDefaultBasicRules();
            var workspace = new ProjectWorkspace
            {
                Id = wsId,
                Name = trimmedName,
                Path = canonicalPath,
                FutureAccessToken = request.FutureAccessToken,
                IsGuardAttached = true,
                BasicRules = basicRules
            };

            AgentConfig? defaultAgent = null;
            if (!string.IsNullOrEmpty(trimmedAgent))
            {
                defaultAgent = CreateDefaultAgent(wsId, trimmedName, canonicalPath, trimmedAgent, guardEnabled: true, basicRules);
                workspace.Agents.Add(defaultAgent);
                createdAgentId = defaultAgent.Id;
            }

            createdWorkspaceId = wsId;

            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }
            _classFolderSync?.SyncWorkspace(workspace);
            await SyncOsGuardBoundedAsync(workspace, ct).ConfigureAwait(false);
            TriggerShimSyncInBackground();
            var wrappedPaths = _mcpWrapper?.WrapProjectConfigs(workspace, defaultAgent);
            await NotifyRulesChangedAsync(workspace, ct).ConfigureAwait(false);
            _logger.LogInformation(
                "Registered workspace {WorkspaceId} ({WorkspaceName}) at {WorkspacePath} (Agents={AgentCount}).",
                wsId,
                trimmedName,
                canonicalPath,
                workspace.Agents.Count);

            var effectiveAgent = defaultAgent ?? new AgentConfig
            {
                Id = $"runtime-{wsId}",
                Name = "Workspace Agent",
                ShortName = "Workspace",
                ProjectId = wsId,
                ProjectName = trimmedName,
                WorkspacePath = canonicalPath
            };
            var snippet = BuildMcpConfigSnippet(workspace, effectiveAgent, targetCommand: null, targetArgs: null);
            createdWorkspaceId = null;
            return new WorkspaceMutationResponse(
                true,
                Workspace: workspace.ToDto(),
                McpConfig: snippet,
                WrappedConfigPaths: wrappedPaths);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!string.IsNullOrWhiteSpace(createdWorkspaceId))
            {
                await RollbackPartialWorkspaceRegistrationAsync(createdWorkspaceId, createdAgentId, createdWorkspacePath, CancellationToken.None)
                    .ConfigureAwait(false);
            }

            _logger.LogError(ex, "Workspace registration failed for '{WorkspaceName}' at '{WorkspacePath}'.", trimmedName, trimmedPath);
            return new WorkspaceMutationResponse(false, Error: $"Workspace registration failed: {ex.Message}");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<WorkspaceMutationResponse> AutoGuardWorkspaceAsync(
        WorkspaceAutoGuardRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var trimmedPath = (request.WorkspacePath ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmedPath) || string.Equals(trimmedPath, @"C:\Projects\", StringComparison.OrdinalIgnoreCase))
        {
            return new WorkspaceMutationResponse(false, Error: "A valid workspace directory path is required.");
        }

        var canonicalPath = CanonicalizeWorkspacePath(trimmedPath);
        var normalizedCandidate = PolicyEngine.NormalizeWindowsPath(canonicalPath);
        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var existing = _guardrailStore.LoadAllWorkspaces();
            var match = existing.FirstOrDefault(
                w => string.Equals(PolicyEngine.NormalizeWindowsPath(w.Path), normalizedCandidate, StringComparison.Ordinal));

            if (match is not null)
            {
                match.IsGuardAttached = true;
                foreach (var a in match.Agents)
                {
                    a.GuardAttached = true;
                }

                _guardrailStore.SaveWorkspace(match);
                if (_boundaryRepository is not null)
                {
                    await _boundaryRepository.UpsertWorkspaceAsync(match, ct).ConfigureAwait(false);
                }

                _classFolderSync?.SyncWorkspace(match);
                await SyncOsGuardBoundedAsync(match, ct).ConfigureAwait(false);
                TriggerShimSyncInBackground();
                var primaryAgent = match.Agents.FirstOrDefault();
                var wrappedPaths = _mcpWrapper?.WrapProjectConfigs(match, primaryAgent);
                await NotifyRulesChangedAsync(match, ct).ConfigureAwait(false);

                var effectiveAgent = primaryAgent ?? new AgentConfig
                {
                    Id = $"runtime-{match.Id}",
                    Name = "Workspace Agent",
                    ShortName = "Workspace",
                    ProjectId = match.Id,
                    ProjectName = match.Name,
                    WorkspacePath = match.Path
                };
                var snippet = BuildMcpConfigSnippet(match, effectiveAgent, targetCommand: null, targetArgs: null);
                return new WorkspaceMutationResponse(
                    true,
                    Workspace: match.ToDto(),
                    McpConfig: snippet,
                    WrappedConfigPaths: wrappedPaths);
            }
        }
        finally
        {
            _mutationLock.Release();
        }

        var derivedName = !string.IsNullOrWhiteSpace(request.Name)
            ? request.Name.Trim()
            : Path.GetFileName(trimmedPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (string.IsNullOrWhiteSpace(derivedName))
        {
            derivedName = "Workspace";
        }

        return await RegisterWorkspaceAsync(
            new WorkspaceRegisterRequest(
                Name: derivedName,
                Path: canonicalPath,
                InitialAgentName: (request.InitialAgentName ?? string.Empty).Trim(),
                FutureAccessToken: request.FutureAccessToken),
            ct).ConfigureAwait(false);
    }

    public async Task<WorkspaceMutationResponse> GuardDetectedAgentAsync(
        AgentGuardRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        DetectedAgentDto? detected = _discoveryService?.GetCachedSnapshot().Agents
            .FirstOrDefault(a => string.Equals(a.Id, request.DetectedAgentId, StringComparison.OrdinalIgnoreCase));

        if (detected is null && _discoveryService is not null)
        {
            var fresh = await _discoveryService.ScanAsync(ct).ConfigureAwait(false);
            detected = fresh.Agents.FirstOrDefault(
                a => string.Equals(a.Id, request.DetectedAgentId, StringComparison.OrdinalIgnoreCase));
        }

        var targetPath = !string.IsNullOrWhiteSpace(request.WorkspacePath)
            ? request.WorkspacePath.Trim()
            : detected?.WorkingDirectory;

        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return new WorkspaceMutationResponse(
                false,
                Error: "Detected agent has no active project folder path; register or specify a workspace directory first.");
        }

        var agentName = detected?.Name ?? "Detected AI Agent";
        var guardResult = await AutoGuardWorkspaceAsync(
            new WorkspaceAutoGuardRequest(
                WorkspacePath: targetPath,
                Name: request.WorkspaceName,
                InitialAgentName: agentName),
            ct).ConfigureAwait(false);

        if (!guardResult.Ok || guardResult.Workspace is null)
        {
            return guardResult;
        }

        // Ensure an agent profile matching detected.Name exists inside that workspace.
        var existingAgent = guardResult.Workspace.Agents.FirstOrDefault(
            a => string.Equals(a.Name, agentName, StringComparison.OrdinalIgnoreCase));

        if (existingAgent is null)
        {
            var addResult = await AddAgentAsync(
                new AgentAddRequest(guardResult.Workspace.Id, agentName),
                ct).ConfigureAwait(false);
            if (addResult.Ok && addResult.Agent is not null)
            {
                var updatedWorkspace = _guardrailStore.GetWorkspace(guardResult.Workspace.Id);
                var createdModel = updatedWorkspace?.Agents.FirstOrDefault(
                    a => string.Equals(a.Id, addResult.Agent.Id, StringComparison.OrdinalIgnoreCase));
                var snippet = updatedWorkspace is not null && createdModel is not null
                    ? BuildMcpConfigSnippet(updatedWorkspace, createdModel, targetCommand: null, targetArgs: null)
                    : guardResult.McpConfig;

                return new WorkspaceMutationResponse(
                    true,
                    Workspace: updatedWorkspace?.ToDto() ?? guardResult.Workspace,
                    McpConfig: snippet,
                    WrappedConfigPaths: guardResult.WrappedConfigPaths);
            }
        }

        return guardResult;
    }

    public Task<McpWrapperConfigResponse> GenerateMcpWrapperConfigAsync(
        McpWrapperConfigRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        ProjectWorkspace? workspace = null;
        AgentConfig? agent = null;

        if (!string.IsNullOrWhiteSpace(request.AgentId))
        {
            var found = _guardrailStore.FindAgent(request.AgentId);
            if (found is not null)
            {
                (workspace, agent) = found.Value;
            }
        }

        if (workspace is null && !string.IsNullOrWhiteSpace(request.WorkspaceId))
        {
            workspace = _guardrailStore.GetWorkspace(request.WorkspaceId);
            agent ??= workspace?.Agents.FirstOrDefault();
        }

        if (workspace is null && !string.IsNullOrWhiteSpace(request.WorkspacePath))
        {
            var norm = PolicyEngine.NormalizeWindowsPath(request.WorkspacePath);
            workspace = _guardrailStore.LoadAllWorkspaces().FirstOrDefault(
                w => string.Equals(PolicyEngine.NormalizeWindowsPath(w.Path), norm, StringComparison.Ordinal));
            agent ??= workspace?.Agents.FirstOrDefault();
        }

        if (workspace is null || agent is null)
        {
            if (string.IsNullOrWhiteSpace(request.WorkspacePath) || string.IsNullOrWhiteSpace(request.AgentId))
            {
                return Task.FromResult(new McpWrapperConfigResponse(
                    Ok: false,
                    ConfigJson: string.Empty,
                    ServerKey: string.Empty,
                    AgentId: string.Empty,
                    WorkspaceId: null,
                    Error: "Register a workspace or supply both a workspace path and agent ID to generate MCP config."));
            }

            var targetPath = CanonicalizeWorkspacePath(request.WorkspacePath);
            var targetAgentId = request.AgentId.Trim();
            var snippet = BuildRawMcpConfigJson(
                serverKey: "aegisx-guarded-workspace",
                agentId: targetAgentId,
                workspacePath: targetPath,
                targetCommand: request.TargetCommand,
                targetArgs: request.TargetArgs);

            return Task.FromResult(new McpWrapperConfigResponse(
                Ok: true,
                ConfigJson: snippet,
                ServerKey: "aegisx-guarded-workspace",
                AgentId: targetAgentId,
                WorkspaceId: null));
        }

        return Task.FromResult(BuildMcpConfigSnippet(workspace, agent, request.TargetCommand, request.TargetArgs));
    }

    public async Task<IpcAckResponse> DeleteWorkspaceAsync(
        WorkspaceDeleteRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.WorkspaceId))
        {
            return new IpcAckResponse(false, "WorkspaceId is required.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var workspace = _guardrailStore.GetWorkspace(request.WorkspaceId);
            if (workspace is null)
            {
                if (_boundaryRepository is not null)
                {
                    await _boundaryRepository.DeleteWorkspaceAsync(request.WorkspaceId, ct).ConfigureAwait(false);
                }
                await NotifyRulesChangedAsync(updatedWorkspace: null, ct).ConfigureAwait(false);
                return new IpcAckResponse(true, $"Workspace '{request.WorkspaceId}' already removed.");
            }

            _guardrailStore.DeleteWorkspace(workspace.Id);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.DeleteWorkspaceAsync(workspace.Id, ct).ConfigureAwait(false);
            }
            _mcpWrapper?.UnwrapOrRestoreProjectConfigs(workspace);
            _classFolderSync?.RemoveWorkspaceClassFolder(workspace);
            _classFolderSync?.SyncGlobalAgyHookState(_guardrailStore.LoadAllWorkspaces());
            await ClearOsGuardBoundedAsync(workspace.Path, ct).ConfigureAwait(false);
            await NotifyRulesChangedAsync(updatedWorkspace: null, ct).ConfigureAwait(false);

            foreach (var agent in workspace.Agents)
            {
                await _sessionApprovals.RevokeForAgentAsync(agent.Id, ct).ConfigureAwait(false);
            }

            var proxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
            bool removedAnyProxy = false;
            foreach (var proxy in proxies.Where(p => string.Equals(p.WorkspaceId, workspace.Id, StringComparison.OrdinalIgnoreCase)))
            {
                if (await _proxyRepository.DeleteAsync(proxy.Id, ct).ConfigureAwait(false))
                {
                    removedAnyProxy = true;
                }
            }

            if (removedAnyProxy)
            {
                var updated = await _proxyLifecycle.ListActiveProxiesAsync(ct).ConfigureAwait(false);
                await _broadcaster.BroadcastAsync(IpcMessageTypes.ProxyUpdated, new ProxyListEvent(updated), ct).ConfigureAwait(false);
            }

            _logger.LogInformation("Deleted workspace {WorkspaceId} ({WorkspaceName}).", workspace.Id, workspace.Name);
            return new IpcAckResponse(true, $"Workspace '{workspace.Name}' deleted.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<IpcAckResponse> ToggleWorkspaceGuardAsync(
        WorkspaceToggleGuardRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var res = await SetWorkspaceGuardAttachedInternalAsync(
            request.WorkspaceId,
            request.Enabled,
            propagateToAgents: true,
            ct).ConfigureAwait(false);

        return new IpcAckResponse(
            res.Ok,
            res.Error ?? $"Workspace guard set to {(request.Enabled ? "ON" : "OFF")}.");
    }

    public Task<WorkspaceMutationResponse> SetWorkspaceGuardAttachedAsync(
        WorkspaceSetGuardAttachedRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SetWorkspaceGuardAttachedInternalAsync(
            request.WorkspaceId,
            request.IsGuardAttached,
            propagateToAgents: false,
            ct);
    }

    private async Task<WorkspaceMutationResponse> SetWorkspaceGuardAttachedInternalAsync(
        string? workspaceId,
        bool attached,
        bool propagateToAgents,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
        {
            return new WorkspaceMutationResponse(false, Error: "WorkspaceId is required.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var workspace = _guardrailStore.GetWorkspace(workspaceId);
            if (workspace is null)
            {
                return new WorkspaceMutationResponse(false, Error: $"Workspace '{workspaceId}' not found.");
            }

            workspace.IsGuardAttached = attached;
            if (propagateToAgents)
            {
                foreach (var agent in workspace.Agents)
                {
                    agent.GuardAttached = attached;
                }
            }
            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }

            if (attached)
            {
                var primary = workspace.Agents.FirstOrDefault(a => a.GuardAttached) ?? workspace.Agents.FirstOrDefault();
                _ = _mcpWrapper?.WrapProjectConfigs(workspace, primary);
            }
            else
            {
                _mcpWrapper?.UnwrapOrRestoreProjectConfigs(workspace);
            }

            _classFolderSync?.SyncWorkspace(workspace);
            _classFolderSync?.SyncGlobalAgyHookState(_guardrailStore.LoadAllWorkspaces());
            await SyncOsGuardBoundedAsync(workspace, ct).ConfigureAwait(false);
            if (attached)
            {
                TriggerShimSyncInBackground();
            }
            await NotifyRulesChangedAsync(workspace, ct).ConfigureAwait(false);
            _logger.LogInformation("Set workspace {WorkspaceId} Attach Guard to {Attached}.", workspace.Id, attached);

            return new WorkspaceMutationResponse(true, Workspace: workspace.ToDto());
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<WorkspaceMutationResponse> UpdateWorkspaceBasicRulesAsync(
        WorkspaceUpdateBasicRulesRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.WorkspaceId))
        {
            return new WorkspaceMutationResponse(false, Error: "WorkspaceId is required.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var workspace = _guardrailStore.GetWorkspace(request.WorkspaceId);
            if (workspace is null)
            {
                return new WorkspaceMutationResponse(false, Error: $"Workspace '{request.WorkspaceId}' not found.");
            }

            var incoming = (request.BasicRules ?? [])
                .Select(r => new ToolPermission
                {
                    Tool = ToolActionMapper.NormalizeTool(r.Tool),
                    Scope = string.IsNullOrWhiteSpace(r.Scope) ? "Workspace Root" : r.Scope.Trim(),
                    Decision = r.Decision == PolicyRuleDecision.Block
                        ? PolicyRuleDecision.Block
                        : PolicyRuleDecision.Allow,
                    IsCustomized = false
                })
                .ToList();

            var normalizedBasicRules = ToolActionMapper.NormalizeBasicRules(incoming);
            workspace.BasicRules.Clear();
            foreach (var rule in normalizedBasicRules)
            {
                workspace.BasicRules.Add(rule);
            }

            // Sync BasicRules -> non-customized matching permissions across configured agents.
            var basicDecisionByTool = normalizedBasicRules.ToDictionary(
                r => r.Tool,
                r => r.Decision,
                StringComparer.OrdinalIgnoreCase);

            foreach (var agent in workspace.Agents)
            {
                for (int i = 0; i < agent.Permissions.Count; i++)
                {
                    var perm = agent.Permissions[i];
                    var canonical = ToolActionMapper.NormalizeTool(perm.Tool);
                    if (ToolActionMapper.IsBasicRuleTool(canonical) &&
                        !perm.IsCustomized &&
                        basicDecisionByTool.TryGetValue(canonical, out var updatedDecision))
                    {
                        if (!string.Equals(perm.Tool, canonical, StringComparison.Ordinal))
                        {
                            agent.Permissions[i] = new ToolPermission
                            {
                                Tool = canonical,
                                Scope = perm.Scope,
                                Decision = updatedDecision,
                                IsCustomized = false
                            };
                        }
                        else
                        {
                            perm.Decision = updatedDecision;
                        }
                    }
                }
            }

            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }

            _classFolderSync?.SyncWorkspace(workspace);
            _classFolderSync?.SyncGlobalAgyHookState(_guardrailStore.LoadAllWorkspaces());
            await SyncOsGuardBoundedAsync(workspace, ct).ConfigureAwait(false);
            await NotifyRulesChangedAsync(workspace, ct).ConfigureAwait(false);
            _logger.LogInformation("Updated Basic Rules for workspace {WorkspaceId} ({WorkspaceName}).", workspace.Id, workspace.Name);

            return new WorkspaceMutationResponse(true, Workspace: workspace.ToDto());
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<AgentMutationResponse> AddAgentAsync(
        AgentAddRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var trimmedName = (request.AgentName ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmedName))
        {
            return new AgentMutationResponse(false, Error: "Agent profile name is required.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var workspace = _guardrailStore.GetWorkspace(request.WorkspaceId);
            if (workspace is null)
            {
                return new AgentMutationResponse(false, Error: $"Workspace '{request.WorkspaceId}' not found.");
            }

            if (workspace.Agents.Any(a => string.Equals(a.Name, trimmedName, StringComparison.OrdinalIgnoreCase)))
            {
                return new AgentMutationResponse(false, Error: "An agent with this name already exists in this project.");
            }

            var agent = CreateDefaultAgent(workspace.Id, workspace.Name, workspace.Path, trimmedName, guardEnabled: true, workspace.BasicRules);
            workspace.Agents.Add(agent);
            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }
            _classFolderSync?.SyncWorkspace(workspace);
            await NotifyRulesChangedAsync(workspace, ct).ConfigureAwait(false);

            _logger.LogInformation("Added agent {AgentId} ({AgentName}) to workspace {WorkspaceId}.", agent.Id, agent.Name, workspace.Id);
            return new AgentMutationResponse(true, Agent: agent.ToDto());
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<IpcAckResponse> DeleteAgentAsync(
        AgentDeleteRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var workspace = _guardrailStore.GetWorkspace(request.WorkspaceId);
            if (workspace is null)
            {
                if (_boundaryRepository is not null)
                {
                    await _boundaryRepository.DeleteWorkspaceAsync(request.WorkspaceId, ct).ConfigureAwait(false);
                }
                await NotifyRulesChangedAsync(updatedWorkspace: null, ct).ConfigureAwait(false);
                return new IpcAckResponse(true, $"Workspace '{request.WorkspaceId}' already removed.");
            }

            var target = workspace.Agents.FirstOrDefault(a => string.Equals(a.Id, request.AgentId, StringComparison.OrdinalIgnoreCase));
            if (target is null)
            {
                return new IpcAckResponse(false, $"Agent '{request.AgentId}' not found in workspace '{workspace.Id}'.");
            }

            workspace.Agents.Remove(target);
            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }
            _classFolderSync?.SyncWorkspace(workspace);
            await NotifyRulesChangedAsync(workspace, ct).ConfigureAwait(false);

            await _sessionApprovals.RevokeForAgentAsync(target.Id, ct).ConfigureAwait(false);

            var proxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
            bool removedAnyProxy = false;
            foreach (var proxy in proxies.Where(p => string.Equals(p.AgentId, target.Id, StringComparison.OrdinalIgnoreCase)))
            {
                if (await _proxyRepository.DeleteAsync(proxy.Id, ct).ConfigureAwait(false))
                {
                    removedAnyProxy = true;
                }
            }

            if (removedAnyProxy)
            {
                var updated = await _proxyLifecycle.ListActiveProxiesAsync(ct).ConfigureAwait(false);
                await _broadcaster.BroadcastAsync(IpcMessageTypes.ProxyUpdated, new ProxyListEvent(updated), ct).ConfigureAwait(false);
            }

            _logger.LogInformation("Deleted agent {AgentId} from workspace {WorkspaceId}.", target.Id, workspace.Id);
            return new IpcAckResponse(true, $"Agent '{target.Name}' deleted.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<IpcAckResponse> UpdateAgentRulesAsync(
        AgentUpdateRulesRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var validatedRegexes = new List<string>();
        foreach (var rawRegex in request.ShellRegexPatterns ?? [])
        {
            var trimmed = (rawRegex ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            try
            {
                _ = new Regex(trimmed, RegexOptions.IgnoreCase);
            }
            catch (ArgumentException)
            {
                return new IpcAckResponse(false, $"Invalid regular expression syntax: '{trimmed}'.");
            }

            if (!validatedRegexes.Contains(trimmed, StringComparer.Ordinal))
            {
                validatedRegexes.Add(trimmed);
            }
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var found = _guardrailStore.FindAgent(request.AgentId);
            if (found is null)
            {
                return new IpcAckResponse(false, $"Agent '{request.AgentId}' not found.");
            }

            var (workspace, agent) = found.Value;

            agent.GuardAttached = request.GuardAttached;

            agent.Permissions.Clear();
            var seenTools = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var perm in request.Permissions ?? [])
            {
                var tool = ToolActionMapper.NormalizeTool(perm.Tool);
                if (string.IsNullOrEmpty(tool) || !seenTools.Add(tool))
                {
                    continue;
                }

                var scope = string.IsNullOrWhiteSpace(perm.Scope) ? "Custom tool guardrail" : perm.Scope.Trim();
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = tool,
                    Scope = scope,
                    Decision = perm.Decision,
                    IsCustomized = perm.IsCustomized
                });
            }

            agent.PathJailPatterns.Clear();
            foreach (var rawPattern in request.PathJailPatterns ?? [])
            {
                var trimmed = (rawPattern ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(trimmed) &&
                    !agent.PathJailPatterns.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
                {
                    agent.PathJailPatterns.Add(trimmed);
                }
            }

            agent.ShellRegexPatterns.Clear();
            foreach (var pattern in validatedRegexes)
            {
                agent.ShellRegexPatterns.Add(pattern);
            }

            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }
            _classFolderSync?.SyncWorkspace(workspace);
            await NotifyRulesChangedAsync(workspace, ct).ConfigureAwait(false);
            _logger.LogInformation("Updated guardrail rules for agent {AgentId} in workspace {WorkspaceId}.", agent.Id, workspace.Id);

            return new IpcAckResponse(true, $"Rules updated for agent '{agent.Name}'.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    private static readonly TimeSpan BoundedOsGuardWait = TimeSpan.FromMilliseconds(250);

    private async Task SyncOsGuardBoundedAsync(ProjectWorkspace workspace, CancellationToken ct)
    {
        if (_osGuard is null)
        {
            return;
        }

        // Wait briefly so small/test folders finish NTFS ACL updates inline before returning,
        // while multi-thousand-file folders finish asynchronously inside NtfsAgentGuardService
        // without causing 10s IPC timeouts in the desktop UI.
        var syncTask = _osGuard.SyncWorkspaceAsync(workspace, CancellationToken.None);
        var completed = await Task.WhenAny(syncTask, Task.Delay(BoundedOsGuardWait, ct)).ConfigureAwait(false);
        if (completed == syncTask)
        {
            await syncTask.ConfigureAwait(false);
        }
        else
        {
            _ = syncTask.ContinueWith(
                t => _logger.LogWarning(t.Exception, "Background NTFS ACL sync failed for workspace {WorkspaceId}.", workspace.Id),
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private async Task ClearOsGuardBoundedAsync(string workspacePath, CancellationToken ct)
    {
        if (_osGuard is null || string.IsNullOrWhiteSpace(workspacePath))
        {
            return;
        }

        var clearTask = _osGuard.ClearWorkspaceAsync(workspacePath, CancellationToken.None);
        var completed = await Task.WhenAny(clearTask, Task.Delay(BoundedOsGuardWait, ct)).ConfigureAwait(false);
        if (completed == clearTask)
        {
            await clearTask.ConfigureAwait(false);
        }
        else
        {
            _ = clearTask.ContinueWith(
                t => _logger.LogWarning(t.Exception, "Background NTFS ACL cleanup failed for path '{WorkspacePath}'.", workspacePath),
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private void TriggerShimSyncInBackground()
    {
        if (_agentShimService is null)
        {
            return;
        }

        var shimService = _agentShimService;
        _ = Task.Run(async () =>
        {
            try
            {
                await shimService.EnsureShimsSynchronizedAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Background agent shim synchronization failed.");
            }
        });
    }

    private async Task NotifyRulesChangedAsync(ProjectWorkspace? updatedWorkspace, CancellationToken ct)
    {
        _ruleCache?.ReloadFromStore();
        if (_folderGuardWatcher is not null)
        {
            await _folderGuardWatcher.SyncWatchersAsync(ct).ConfigureAwait(false);
        }
        if (_discoveryService is not null)
        {
            await _discoveryService.RefreshGuardedStateAsync(ct).ConfigureAwait(false);
        }

        if (updatedWorkspace is not null)
        {
            try
            {
                await _broadcaster.BroadcastAsync(
                    IpcMessageTypes.ProjectRulesUpdated,
                    new ProjectRulesUpdatedEvent(updatedWorkspace.ToDto(), DateTimeOffset.UtcNow),
                    ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Failed broadcasting project.rules.updated for workspace {WorkspaceId}.", updatedWorkspace.Id);
            }
        }
    }

    public void Dispose()
    {
        _mutationLock.Dispose();
    }

    private McpWrapperConfigResponse BuildMcpConfigSnippet(
        ProjectWorkspace workspace,
        AgentConfig agent,
        string? targetCommand,
        IReadOnlyList<string>? targetArgs)
    {
        var slug = new string(workspace.Name
            .Select(ch => char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-')
            .ToArray()).Trim('-');
        if (string.IsNullOrWhiteSpace(slug))
        {
            slug = workspace.Id;
        }

        var serverKey = $"aegisx-guarded-{slug}";
        var json = BuildRawMcpConfigJson(serverKey, agent.Id, workspace.Path, targetCommand, targetArgs);
        return new McpWrapperConfigResponse(
            Ok: true,
            ConfigJson: json,
            ServerKey: serverKey,
            AgentId: agent.Id,
            WorkspaceId: workspace.Id);
    }

    private string BuildRawMcpConfigJson(
        string serverKey,
        string agentId,
        string workspacePath,
        string? targetCommand,
        IReadOnlyList<string>? targetArgs)
    {
        var pipeEndpoint = PipeEndpointHelper.ResolveEndpoint(
            _options.NamedPipe.Endpoint,
            _options.NamedPipe.ScopeEndpointByUserSid);

        var cmd = string.IsNullOrWhiteSpace(targetCommand) ? "npx" : targetCommand.Trim();
        var argsList = new List<string>
        {
            "--agent",
            agentId,
            "--pipe",
            pipeEndpoint,
            "--workspace",
            workspacePath,
            "--target",
            cmd,
            "--"
        };

        if (targetArgs is { Count: > 0 })
        {
            argsList.AddRange(targetArgs);
        }
        else if (string.Equals(cmd, "npx", StringComparison.OrdinalIgnoreCase))
        {
            argsList.Add("-y");
            argsList.Add("@modelcontextprotocol/server-filesystem");
            argsList.Add(workspacePath);
        }

        var docObj = new Dictionary<string, object>
        {
            ["mcpServers"] = new Dictionary<string, object>
            {
                [serverKey] = new
                {
                    command = "AegisX.McpProxy.exe",
                    args = argsList
                }
            }
        };

        return JsonSerializer.Serialize(docObj, SnippetJsonOptions);
    }

    private async Task RollbackPartialWorkspaceRegistrationAsync(
        string workspaceId,
        string? agentId,
        string? workspacePath,
        CancellationToken ct)
    {
        if (_osGuard is not null && !string.IsNullOrWhiteSpace(workspacePath))
        {
            try
            {
                await _osGuard.ClearWorkspaceAsync(workspacePath, ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        if (!_guardrailStore.IsTamperedDenyAll)
        {
            try
            {
                _guardrailStore.DeleteWorkspace(workspaceId);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Best-effort vault rollback failed for workspace {WorkspaceId}.", workspaceId);
            }
        }

        if (_boundaryRepository is not null)
        {
            try
            {
                await _boundaryRepository.DeleteWorkspaceAsync(workspaceId, ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        try
        {
            _ruleCache?.ReloadFromStore();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Best-effort rule cache reload failed during rollback for workspace {WorkspaceId}.", workspaceId);
        }

        if (!string.IsNullOrWhiteSpace(agentId))
        {
            try
            {
                await _sessionApprovals.RevokeForAgentAsync(agentId, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Best-effort session approval cleanup failed for agent {AgentId}.", agentId);
            }
        }

        try
        {
            var proxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
            foreach (var proxy in proxies.Where(p => string.Equals(p.WorkspaceId, workspaceId, StringComparison.OrdinalIgnoreCase)))
            {
                await _proxyRepository.DeleteAsync(proxy.Id, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Best-effort SQLite proxy cleanup failed for workspace {WorkspaceId}.", workspaceId);
        }
    }

    private string ResolvePreferredAgentName(string workspacePath, string workspaceName)
    {
        var liveMatch = _discoveryService?.GetCachedSnapshot().Agents.FirstOrDefault(a =>
            !string.IsNullOrWhiteSpace(a.WorkingDirectory) &&
            string.Equals(
                PolicyEngine.NormalizeWindowsPath(a.WorkingDirectory),
                PolicyEngine.NormalizeWindowsPath(workspacePath),
                StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(liveMatch?.Name))
        {
            return liveMatch.Name;
        }

        var markers = AgentDiscoveryService.ScanWorkspaceFootprint(workspacePath);
        if (markers.Any(m => m.Contains("claude", StringComparison.OrdinalIgnoreCase)))
        {
            return "Claude Code";
        }
        if (markers.Any(m => m.Contains("gemini", StringComparison.OrdinalIgnoreCase)))
        {
            return "Antigravity CLI";
        }
        if (markers.Any(m => m.Contains("cursor", StringComparison.OrdinalIgnoreCase)))
        {
            return "Cursor Agent";
        }

        return string.IsNullOrWhiteSpace(workspaceName) ? "Workspace Agent" : $"{workspaceName} Agent";
    }

    private static string CanonicalizeWorkspacePath(string rawPath)
    {
        var trimmed = (rawPath ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return string.Empty;
        }

        var resolved = HardenedPolicyEvaluator.TryResolveFinalTargetPath(trimmed, trimmed);
        if (!string.IsNullOrWhiteSpace(resolved))
        {
            return resolved.Length > 3 ? resolved.TrimEnd('\\', '/') : resolved;
        }

        try
        {
            var full = Path.GetFullPath(trimmed);
            return full.Length > 3 ? full.TrimEnd('\\', '/') : full;
        }
        catch
        {
            return trimmed.Length > 3 ? trimmed.TrimEnd('\\', '/') : trimmed;
        }
    }

    internal static AgentConfig CreateDefaultAgent(
        string workspaceId,
        string projectName,
        string workspacePath,
        string agentName,
        bool guardEnabled,
        IEnumerable<ToolPermission>? basicRules = null)
    {
        var agentId = $"agent-{Guid.NewGuid():N}"[..18];
        var shortName = agentName.EndsWith(" Agent", StringComparison.OrdinalIgnoreCase)
            ? agentName[..^6].Trim()
            : agentName;

        var normalizedBasic = ToolActionMapper.NormalizeBasicRules(basicRules);
        var permissions = new System.Collections.ObjectModel.ObservableCollection<ToolPermission>();
        foreach (var basic in normalizedBasic)
        {
            permissions.Add(new ToolPermission
            {
                Tool = basic.Tool,
                Scope = basic.Scope,
                Decision = basic.Decision,
                IsCustomized = false
            });
        }

        return new AgentConfig
        {
            Id = agentId,
            Name = agentName,
            ShortName = string.IsNullOrWhiteSpace(shortName) ? agentName : shortName,
            ProjectId = workspaceId,
            ProjectName = projectName,
            WorkspacePath = workspacePath,
            GuardAttached = guardEnabled,
            Connected = false,
            Permissions = permissions,
            PathJailPatterns = [$"{workspacePath.TrimEnd('\\')}\\**"],
            ShellRegexPatterns = [@"(^|[;&|`(\s])(rm\s+-rf|del\s+/s|curl.*\|\s*sh|iwr.*\|\s*iex)"]
        };
    }
}
