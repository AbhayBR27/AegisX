using System.Collections.Concurrent;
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
    private sealed class PendingWorkspaceSync
    {
        public readonly object Gate = new();
        public CancellationTokenSource Cts = new();
        public Task ActiveTask = Task.CompletedTask;
    }

    private static readonly JsonSerializerOptions SnippetJsonOptions = new() { WriteIndented = true };

    private readonly SemaphoreSlim _mutationLock = new(1, 1);
    private readonly ConcurrentDictionary<string, PendingWorkspaceSync> _pendingWorkspaceSyncs = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, string> _liveAgentPidToWorkspace = new();
    private readonly CancellationTokenSource _disposeCts = new();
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
    private readonly LocalStateSecurityService? _localStateSecurity;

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
        IAgentShimService? agentShimService = null,
        LocalStateSecurityService? localStateSecurity = null)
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
        _localStateSecurity = localStateSecurity;

        if (_discoveryService is not null)
        {
            _discoveryService.AgentStarted += OnDiscoveryAgentStartedOrUpdated;
            _discoveryService.AgentUpdated += OnDiscoveryAgentUpdated;
            _discoveryService.AgentExited += OnDiscoveryAgentExited;
        }
    }

    public async Task<StateSnapshotDto> GetStateSnapshotAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var workspaces = _guardrailStore.LoadAllWorkspaces();
        WorkspacePathHierarchy.ApplyHierarchyMetadata(workspaces);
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
            ActiveGuardedProjects: workspaces.Count(w => w.EffectiveGuardAttached),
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

        var trimmedPath = NormalizeFolderPathInput(request.Path);
        var trimmedAgent = (request.InitialAgentName ?? string.Empty).Trim();

        if (string.IsNullOrEmpty(trimmedPath) || string.Equals(trimmedPath, @"C:\Projects\", StringComparison.OrdinalIgnoreCase))
        {
            return new WorkspaceMutationResponse(false, Error: "Folder doesn't exist.");
        }

        if (!TryValidateExistingDirectory(trimmedPath, out var validatedPath, out var pathError))
        {
            return new WorkspaceMutationResponse(false, Error: pathError);
        }

        var trimmedName = !string.IsNullOrWhiteSpace(request.Name)
            ? request.Name.Trim()
            : DeriveWorkspaceNameFromPath(validatedPath);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        string? createdWorkspaceId = null;
        string? createdAgentId = null;
        string? createdWorkspacePath = null;
        try
        {
            var canonicalPath = CanonicalizeWorkspacePath(validatedPath);
            createdWorkspacePath = canonicalPath;
            var normalizedCandidate = PolicyEngine.NormalizeWindowsPath(canonicalPath);
            var existing = _guardrailStore.LoadAllWorkspaces();
            if (existing.Any(w => string.Equals(PolicyEngine.NormalizeWindowsPath(w.Path), normalizedCandidate, StringComparison.Ordinal)))
            {
                return new WorkspaceMutationResponse(false, Error: "This workspace folder is already registered.");
            }

            var wsId = $"ws-{Guid.NewGuid():N}"[..15];
            var basicRules = ToolActionMapper.CreateDefaultBasicRules();
            bool attachGuard = request.AttachGuard;
            bool applySafePreset = request.ApplySafePreset || attachGuard;
            var workspace = new ProjectWorkspace
            {
                Id = wsId,
                Name = trimmedName,
                Path = canonicalPath,
                FutureAccessToken = request.FutureAccessToken,
                IsGuardAttached = attachGuard,
                BasicRules = basicRules
            };

            AgentConfig? defaultAgent = null;
            if (!string.IsNullOrEmpty(trimmedAgent))
            {
                defaultAgent = CreateDefaultAgent(wsId, trimmedName, canonicalPath, trimmedAgent, guardEnabled: attachGuard, basicRules);
                if (applySafePreset)
                {
                    defaultAgent.OverrideBasicRules = false;
                    defaultAgent.Permissions.Clear();
                    foreach (var basic in ToolActionMapper.NormalizeBasicRules(basicRules))
                    {
                        defaultAgent.Permissions.Add(new ToolPermission
                        {
                            Tool = basic.Tool,
                            Scope = basic.Scope,
                            Decision = basic.Decision,
                            IsCustomized = false
                        });
                    }

                    foreach (var cmd in ToolActionMapper.CreateSafePresetAgentCommandRules())
                    {
                        defaultAgent.Permissions.Add(cmd);
                    }
                }

                workspace.Agents.Add(defaultAgent);
                createdAgentId = defaultAgent.Id;
            }

            createdWorkspaceId = wsId;

            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }
            var allWorkspaces = LoadWorkspacesWithHierarchy();
            var wsWithHierarchy = FindWorkspaceById(allWorkspaces, workspace.Id) ?? workspace;
            _classFolderSync?.SyncWorkspace(wsWithHierarchy);
            await SyncOsGuardHierarchyBoundedAsync(allWorkspaces, wsWithHierarchy, ct).ConfigureAwait(false);
            TriggerShimSyncInBackground();
            var wrappedPaths = _mcpWrapper?.WrapProjectConfigs(wsWithHierarchy, defaultAgent);
            await NotifyRulesChangedAsync(wsWithHierarchy, ct, allWorkspaces).ConfigureAwait(false);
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
            var snippet = BuildMcpConfigSnippet(wsWithHierarchy, effectiveAgent, targetCommand: null, targetArgs: null);
            createdWorkspaceId = null;
            return new WorkspaceMutationResponse(
                true,
                Workspace: wsWithHierarchy.ToDto(),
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

                var allWorkspaces = LoadWorkspacesWithHierarchy();
                var matchWithHierarchy = FindWorkspaceById(allWorkspaces, match.Id) ?? match;
                _classFolderSync?.SyncWorkspace(matchWithHierarchy);
                await SyncOsGuardHierarchyBoundedAsync(allWorkspaces, matchWithHierarchy, ct).ConfigureAwait(false);
                TriggerShimSyncInBackground();
                var primaryAgent = matchWithHierarchy.Agents.FirstOrDefault();
                var wrappedPaths = _mcpWrapper?.WrapProjectConfigs(matchWithHierarchy, primaryAgent);
                await NotifyRulesChangedAsync(matchWithHierarchy, ct, allWorkspaces).ConfigureAwait(false);

                var effectiveAgent = primaryAgent ?? new AgentConfig
                {
                    Id = $"runtime-{match.Id}",
                    Name = "Workspace Agent",
                    ShortName = "Workspace",
                    ProjectId = match.Id,
                    ProjectName = match.Name,
                    WorkspacePath = match.Path
                };
                var snippet = BuildMcpConfigSnippet(matchWithHierarchy, effectiveAgent, targetCommand: null, targetArgs: null);
                return new WorkspaceMutationResponse(
                    true,
                    Workspace: matchWithHierarchy.ToDto(),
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
                FutureAccessToken: request.FutureAccessToken,
                AttachGuard: true,
                ApplySafePreset: true),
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

            var preDeleteWorkspaces = LoadWorkspacesWithHierarchy();
            var remainingRelated = preDeleteWorkspaces
                .Where(w => !string.Equals(w.Id, workspace.Id, StringComparison.OrdinalIgnoreCase) &&
                            (WorkspacePathHierarchy.IsStrictAncestorPath(w.Path, workspace.Path) ||
                             WorkspacePathHierarchy.IsStrictAncestorPath(workspace.Path, w.Path)))
                .OrderBy(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path).Length)
                .ToList();

            _guardrailStore.DeleteWorkspace(workspace.Id);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.DeleteWorkspaceAsync(workspace.Id, ct).ConfigureAwait(false);
            }
            _mcpWrapper?.UnwrapOrRestoreProjectConfigs(workspace);
            _classFolderSync?.RemoveWorkspaceClassFolder(workspace);
            var postDeleteWorkspaces = LoadWorkspacesWithHierarchy();
            _classFolderSync?.SyncGlobalAgyHookState(postDeleteWorkspaces);
            await ClearOsGuardBoundedAsync(workspace.Path, ct).ConfigureAwait(false);
            if (remainingRelated.Count > 0 && _osGuard is not null)
            {
                var remainingIds = remainingRelated.Select(r => r.Id).ToList();
                await SyncOsGuardTreeIdsBoundedAsync(postDeleteWorkspaces, remainingIds, ct).ConfigureAwait(false);
            }
            await NotifyRulesChangedAsync(updatedWorkspace: null, ct, postDeleteWorkspaces).ConfigureAwait(false);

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
            disableGuardingAncestors: false,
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
            disableGuardingAncestors: request.DisableGuardingAncestors,
            ct);
    }

    private async Task<WorkspaceMutationResponse> SetWorkspaceGuardAttachedInternalAsync(
        string? workspaceId,
        bool attached,
        bool propagateToAgents,
        bool disableGuardingAncestors,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
        {
            return new WorkspaceMutationResponse(false, Error: "WorkspaceId is required.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var allWorkspaces = LoadWorkspacesWithHierarchy();
            var workspace = FindWorkspaceById(allWorkspaces, workspaceId);
            if (workspace is null)
            {
                return new WorkspaceMutationResponse(false, Error: $"Workspace '{workspaceId}' not found.");
            }

            var workspacesToMutate = new List<ProjectWorkspace>();
            if (!attached && disableGuardingAncestors)
            {
                var guardingAncestors = WorkspacePathHierarchy.GetStrictAncestors(allWorkspaces, workspace.Path)
                    .Where(a => a.IsGuardAttached)
                    .ToList();
                workspacesToMutate.AddRange(guardingAncestors);
            }
            workspacesToMutate.Add(workspace);

            var changed = new List<ProjectWorkspace>();
            foreach (var target in workspacesToMutate)
            {
                bool targetChanged = target.IsGuardAttached != attached ||
                    (propagateToAgents && target.Agents.Any(a => a.GuardAttached != attached));
                if (!targetChanged)
                {
                    continue;
                }

                target.IsGuardAttached = attached;
                if (propagateToAgents)
                {
                    foreach (var agent in target.Agents)
                    {
                        agent.GuardAttached = attached;
                    }
                }

                _guardrailStore.SaveWorkspace(target);
                if (_boundaryRepository is not null)
                {
                    await _boundaryRepository.UpsertWorkspaceAsync(target, ct).ConfigureAwait(false);
                }

                changed.Add(target);
            }

            var refreshedWorkspaces = LoadWorkspacesWithHierarchy();
            var refreshedTarget = FindWorkspaceById(refreshedWorkspaces, workspace.Id) ?? workspace;
            var updatedDto = refreshedTarget.ToDto();

            if (changed.Count == 0)
            {
                return new WorkspaceMutationResponse(true, Workspace: updatedDto);
            }

            _ruleCache?.ReloadFromStore();

            // Trigger coalesced top-down sync from the top-most mutated workspace (syncs ancestors + descendants top-down).
            var topMost = workspacesToMutate
                .OrderBy(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path).Length)
                .First();
            EnqueueWorkspaceSync(topMost.Id);

            var broadcastTargets = refreshedWorkspaces
                .Where(w => changed.Any(c => string.Equals(c.Id, w.Id, StringComparison.OrdinalIgnoreCase)) ||
                            WorkspacePathHierarchy.IsStrictAncestorPath(topMost.Path, w.Path))
                .ToList();
            foreach (var affected in broadcastTargets)
            {
                _ = BroadcastProjectRulesUpdatedAsync(affected.ToDto());
            }

            _logger.LogInformation(
                "Set workspace {WorkspaceId} Attach Guard to {Attached} (DisableGuardingAncestors={DisableAncestors}, MutatedCount={MutatedCount}).",
                workspace.Id,
                attached,
                disableGuardingAncestors,
                changed.Count);

            return new WorkspaceMutationResponse(true, Workspace: updatedDto);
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
            var existingBasicRules = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules);
            var basicDecisionByTool = normalizedBasicRules.ToDictionary(
                r => r.Tool,
                r => r.Decision,
                StringComparer.OrdinalIgnoreCase);

            bool basicListUnchanged =
                existingBasicRules.Count == normalizedBasicRules.Count &&
                existingBasicRules.Zip(normalizedBasicRules).All(pair =>
                    string.Equals(pair.First.Tool, pair.Second.Tool, StringComparison.OrdinalIgnoreCase) &&
                    pair.First.Decision == pair.Second.Decision &&
                    string.Equals(pair.First.Scope, pair.Second.Scope, StringComparison.Ordinal));

            bool agentRulesAlreadySynced = workspace.Agents.All(agent =>
                agent.OverrideBasicRules ||
                agent.Permissions.All(perm =>
                {
                    var canonical = ToolActionMapper.NormalizeTool(perm.Tool);
                    if (!ToolActionMapper.IsBasicRuleTool(canonical))
                    {
                        return true;
                    }

                    return !perm.IsCustomized &&
                           (!basicDecisionByTool.TryGetValue(canonical, out var targetDecision) ||
                            (string.Equals(perm.Tool, canonical, StringComparison.Ordinal) && perm.Decision == targetDecision));
                }));

            if (basicListUnchanged && agentRulesAlreadySynced)
            {
                return new WorkspaceMutationResponse(true, Workspace: workspace.ToDto());
            }

            workspace.BasicRules.Clear();
            foreach (var rule in normalizedBasicRules)
            {
                workspace.BasicRules.Add(rule);
            }

            // Sync BasicRules -> non-overridden agents cleanly, clearing any stale IsCustomized flags.
            foreach (var agent in workspace.Agents)
            {
                if (agent.OverrideBasicRules)
                {
                    continue;
                }

                for (int i = 0; i < agent.Permissions.Count; i++)
                {
                    var perm = agent.Permissions[i];
                    var canonical = ToolActionMapper.NormalizeTool(perm.Tool);
                    if (ToolActionMapper.IsBasicRuleTool(canonical) &&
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
                            perm.IsCustomized = false;
                        }
                    }
                }
            }

            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }

            _ruleCache?.ReloadFromStore();
            var allWorkspaces = LoadWorkspacesWithHierarchy();
            var wsWithHierarchy = FindWorkspaceById(allWorkspaces, workspace.Id) ?? workspace;
            var updatedDto = wsWithHierarchy.ToDto();
            EnqueueWorkspaceSync(workspace.Id);
            _ = BroadcastProjectRulesUpdatedAsync(updatedDto);
            _logger.LogInformation("Updated Basic Rules for workspace {WorkspaceId} ({WorkspaceName}).", workspace.Id, workspace.Name);

            return new WorkspaceMutationResponse(true, Workspace: updatedDto);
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
            EnqueueWorkspaceSync(workspace.Id);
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
            EnqueueWorkspaceSync(workspace.Id);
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
            bool wasOverriding = agent.OverrideBasicRules;
            var previousAgentBasicByTool = agent.Permissions
                .Where(p => ToolActionMapper.IsBasicRuleTool(p.Tool))
                .ToDictionary(
                    p => ToolActionMapper.NormalizeTool(p.Tool),
                    p => ToolActionMapper.NormalizeBinaryDecision(p.Decision),
                    StringComparer.OrdinalIgnoreCase);

            agent.GuardAttached = request.GuardAttached;
            bool hasExplicitBasicCustomization = (request.Permissions ?? [])
                .Any(p => ToolActionMapper.IsBasicRuleTool(ToolActionMapper.NormalizeTool(p.Tool)) && p.IsCustomized);
            agent.OverrideBasicRules = request.OverrideBasicRules || hasExplicitBasicCustomization;

            var normalizedBasicByTool = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules)
                .ToDictionary(r => r.Tool, r => r.Decision, StringComparer.OrdinalIgnoreCase);
            var requestedByTool = new Dictionary<string, ToolPermissionDto>(StringComparer.OrdinalIgnoreCase);
            foreach (var perm in request.Permissions ?? [])
            {
                var tool = ToolActionMapper.NormalizeTool(perm.Tool);
                if (string.IsNullOrEmpty(tool))
                {
                    continue;
                }

                requestedByTool[tool] = perm with
                {
                    Tool = tool,
                    Decision = ToolActionMapper.NormalizeBinaryDecision(perm.Decision)
                };
            }

            var nextPermissions = new List<ToolPermission>(ToolActionMapper.BasicRuleTools.Count + ToolActionMapper.AgentCommandPresets.Count);
            foreach (var basicTool in ToolActionMapper.BasicRuleTools)
            {
                if (agent.OverrideBasicRules)
                {
                    PolicyRuleDecision overrideDecision;
                    if (requestedByTool.TryGetValue(basicTool, out var customBasic))
                    {
                        overrideDecision = ToolActionMapper.NormalizeBinaryDecision(customBasic.Decision);
                    }
                    else if (wasOverriding && previousAgentBasicByTool.TryGetValue(basicTool, out var existingCustom))
                    {
                        overrideDecision = existingCustom;
                    }
                    else
                    {
                        overrideDecision = normalizedBasicByTool.TryGetValue(basicTool, out var projDec)
                            ? projDec
                            : PolicyRuleDecision.Allow;
                    }

                    nextPermissions.Add(new ToolPermission
                    {
                        Tool = basicTool,
                        Scope = ToolActionMapper.GetBasicRuleScope(basicTool),
                        Decision = overrideDecision,
                        IsCustomized = true
                    });
                }
                else
                {
                    nextPermissions.Add(new ToolPermission
                    {
                        Tool = basicTool,
                        Scope = ToolActionMapper.GetBasicRuleScope(basicTool),
                        Decision = normalizedBasicByTool.TryGetValue(basicTool, out var dec) ? dec : PolicyRuleDecision.Allow,
                        IsCustomized = false
                    });
                }
            }

            foreach (var preset in ToolActionMapper.AgentCommandPresets)
            {
                var dec = requestedByTool.TryGetValue(preset.Tool, out var reqPerm)
                    ? ToolActionMapper.NormalizeBinaryDecision(reqPerm.Decision)
                    : preset.DefaultDecision;
                nextPermissions.Add(new ToolPermission
                {
                    Tool = preset.Tool,
                    Scope = preset.Description,
                    Decision = dec,
                    IsCustomized = true
                });
            }

            agent.Permissions.Clear();
            foreach (var p in nextPermissions)
            {
                agent.Permissions.Add(p);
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

            _ruleCache?.ReloadFromStore();
            EnqueueWorkspaceSync(workspace.Id);
            var allForDto = LoadWorkspacesWithHierarchy();
            var wsForDto = FindWorkspaceById(allForDto, workspace.Id) ?? workspace;
            await Task.WhenAny(
                BroadcastProjectRulesUpdatedAsync(wsForDto.ToDto()),
                Task.Delay(150, CancellationToken.None)).ConfigureAwait(false);
            _logger.LogInformation("Updated guardrail rules for agent {AgentId} in workspace {WorkspaceId}.", agent.Id, workspace.Id);

            return new IpcAckResponse(true, $"Rules updated for agent '{agent.Name}'.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<WorkspaceMutationResponse> ApplySafePresetAsync(
        AgentApplySafePresetRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.AgentId))
        {
            return new WorkspaceMutationResponse(false, Error: "AgentId is required.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var found = _guardrailStore.FindAgent(request.AgentId);
            if (found is null)
            {
                return new WorkspaceMutationResponse(false, Error: $"Agent '{request.AgentId}' not found.");
            }

            var (workspace, agent) = found.Value;
            var normalizedBasic = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules);
            bool needsOverride = normalizedBasic.Any(r => r.Decision != PolicyRuleDecision.Allow);

            agent.OverrideBasicRules = needsOverride;
            agent.Permissions.Clear();

            foreach (var basic in normalizedBasic)
            {
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = basic.Tool,
                    Scope = basic.Scope,
                    Decision = needsOverride ? PolicyRuleDecision.Allow : basic.Decision,
                    IsCustomized = needsOverride
                });
            }

            foreach (var cmd in ToolActionMapper.CreateSafePresetAgentCommandRules())
            {
                agent.Permissions.Add(cmd);
            }

            _guardrailStore.SaveWorkspace(workspace);
            if (_boundaryRepository is not null)
            {
                await _boundaryRepository.UpsertWorkspaceAsync(workspace, ct).ConfigureAwait(false);
            }

            _ruleCache?.ReloadFromStore();
            var allForSafeDto = LoadWorkspacesWithHierarchy();
            var wsForSafeDto = FindWorkspaceById(allForSafeDto, workspace.Id) ?? workspace;
            var updatedDto = wsForSafeDto.ToDto();
            EnqueueWorkspaceSync(workspace.Id);
            _ = BroadcastProjectRulesUpdatedAsync(updatedDto);
            _logger.LogInformation("Applied Safe Preset for agent {AgentId} in workspace {WorkspaceId}.", agent.Id, workspace.Id);

            return new WorkspaceMutationResponse(true, Workspace: updatedDto);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    private static readonly TimeSpan BoundedOsGuardWait = TimeSpan.FromMilliseconds(250);

    private List<ProjectWorkspace> LoadWorkspacesWithHierarchy()
    {
        var all = _guardrailStore.LoadAllWorkspaces().ToList();
        WorkspacePathHierarchy.ApplyHierarchyMetadata(all);
        return all;
    }

    private static ProjectWorkspace? FindWorkspaceById(IReadOnlyCollection<ProjectWorkspace> workspaces, string workspaceId) =>
        workspaces.FirstOrDefault(w => string.Equals(w.Id, workspaceId, StringComparison.OrdinalIgnoreCase));

    private async Task SyncOsGuardHierarchyBoundedAsync(
        IReadOnlyCollection<ProjectWorkspace> allWorkspaces,
        ProjectWorkspace workspace,
        CancellationToken ct)
    {
        var affectedIds = new List<string>();
        foreach (var anc in WorkspacePathHierarchy.GetStrictAncestors(allWorkspaces, workspace.Path))
        {
            affectedIds.Add(anc.Id);
        }
        affectedIds.Add(workspace.Id);
        foreach (var desc in WorkspacePathHierarchy.GetStrictDescendants(allWorkspaces, workspace.Path))
        {
            affectedIds.Add(desc.Id);
        }

        await SyncOsGuardTreeIdsBoundedAsync(allWorkspaces, affectedIds, ct).ConfigureAwait(false);
    }

    private async Task SyncOsGuardTreeIdsBoundedAsync(
        IReadOnlyCollection<ProjectWorkspace> allWorkspaces,
        IReadOnlyCollection<string> targetWorkspaceIds,
        CancellationToken ct)
    {
        if (_osGuard is null || targetWorkspaceIds.Count == 0)
        {
            return;
        }

        // Wait briefly so small/test folders finish NTFS ACL updates inline before returning,
        // while multi-thousand-file folders finish asynchronously inside NtfsAgentGuardService
        // without causing 10s IPC timeouts in the desktop UI.
        var syncTask = _osGuard.SyncWorkspaceTreeAsync(allWorkspaces, targetWorkspaceIds, CancellationToken.None);
        var completed = await Task.WhenAny(syncTask, Task.Delay(BoundedOsGuardWait, ct)).ConfigureAwait(false);
        if (completed == syncTask)
        {
            await syncTask.ConfigureAwait(false);
        }
        else
        {
            _ = syncTask.ContinueWith(
                t => _logger.LogWarning(t.Exception, "Background NTFS ACL hierarchy sync failed."),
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

    private void EnqueueWorkspaceSync(string workspaceId)
    {
        if (string.IsNullOrWhiteSpace(workspaceId) || _disposeCts.IsCancellationRequested)
        {
            return;
        }

        var entry = _pendingWorkspaceSyncs.GetOrAdd(workspaceId.Trim(), _ => new PendingWorkspaceSync());
        lock (entry.Gate)
        {
            if (_disposeCts.IsCancellationRequested)
            {
                return;
            }

            try
            {
                entry.Cts.Cancel();
            }
            catch
            {
            }

            CancellationTokenSource nextCts;
            try
            {
                nextCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            var prevTask = entry.ActiveTask;
            entry.Cts = nextCts;
            entry.ActiveTask = RunCoalescedWorkspaceSyncAsync(workspaceId, prevTask, nextCts);
        }
    }

    private async Task RunCoalescedWorkspaceSyncAsync(
        string workspaceId,
        Task previousTask,
        CancellationTokenSource cts)
    {
        try
        {
            try
            {
                await previousTask.ConfigureAwait(false);
            }
            catch
            {
            }

            if (cts.IsCancellationRequested)
            {
                return;
            }

            var allWorkspaces = _guardrailStore.LoadAllWorkspaces().ToList();
            WorkspacePathHierarchy.ApplyHierarchyMetadata(allWorkspaces);
            var workspace = FindWorkspaceById(allWorkspaces, workspaceId);
            if (workspace is not null)
            {
                var orderedAffected = new List<ProjectWorkspace>();
                orderedAffected.AddRange(WorkspacePathHierarchy.GetStrictAncestors(allWorkspaces, workspace.Path));
                orderedAffected.Add(workspace);
                orderedAffected.AddRange(WorkspacePathHierarchy.GetStrictDescendants(allWorkspaces, workspace.Path));

                var orderedTopDown = orderedAffected
                    .GroupBy(w => w.Id, StringComparer.OrdinalIgnoreCase)
                    .Select(g => g.First())
                    .OrderBy(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path).Length)
                    .ThenBy(w => w.Path, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                foreach (var ws in orderedTopDown)
                {
                    if (cts.IsCancellationRequested)
                    {
                        return;
                    }

                    if (ws.EffectiveGuardAttached)
                    {
                        var primary = ws.Agents.FirstOrDefault(a => a.GuardAttached) ?? ws.Agents.FirstOrDefault();
                        _ = _mcpWrapper?.WrapProjectConfigs(ws, primary);
                    }
                    else
                    {
                        _mcpWrapper?.UnwrapOrRestoreProjectConfigs(ws);
                    }

                    _classFolderSync?.SyncWorkspace(ws);
                }

                if (cts.IsCancellationRequested)
                {
                    return;
                }

                if (_osGuard is not null)
                {
                    var affectedIds = orderedTopDown.Select(w => w.Id).ToList();
                    await _osGuard.SyncWorkspaceTreeAsync(allWorkspaces, affectedIds, cts.Token).ConfigureAwait(false);
                }
            }

            if (cts.IsCancellationRequested)
            {
                return;
            }

            _classFolderSync?.SyncGlobalAgyHookState(allWorkspaces);

            if (_folderGuardWatcher is not null)
            {
                await _folderGuardWatcher.SyncWatchersAsync(cts.Token).ConfigureAwait(false);
            }

            if (_discoveryService is not null)
            {
                await _discoveryService.RefreshGuardedStateAsync(cts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Background coalesced sync failed for workspace {WorkspaceId}.", workspaceId);
        }
    }

    public async Task CancelAndDrainPendingWorkspaceSyncsAsync(CancellationToken ct = default)
    {
        try
        {
            await _disposeCts.CancelAsync().ConfigureAwait(false);
        }
        catch
        {
        }

        var tasks = new List<Task>();
        foreach (var entry in _pendingWorkspaceSyncs.Values)
        {
            lock (entry.Gate)
            {
                try
                {
                    entry.Cts.Cancel();
                }
                catch
                {
                }

                if (!entry.ActiveTask.IsCompleted)
                {
                    tasks.Add(entry.ActiveTask);
                }
            }
        }

        if (tasks.Count > 0)
        {
            await Task.WhenAll(tasks).WaitAsync(ct).ConfigureAwait(false);
        }
    }

    internal async Task FlushPendingWorkspaceSyncsAsync(CancellationToken ct = default)
    {
        var tasks = new List<Task>();
        foreach (var entry in _pendingWorkspaceSyncs.Values)
        {
            lock (entry.Gate)
            {
                if (!entry.ActiveTask.IsCompleted)
                {
                    tasks.Add(entry.ActiveTask);
                }
            }
        }

        if (tasks.Count > 0)
        {
            await Task.WhenAll(tasks).WaitAsync(ct).ConfigureAwait(false);
        }
    }

    private void TriggerShimSyncInBackground()
    {
        if (_agentShimService is null && _localStateSecurity is null)
        {
            return;
        }

        var shimService = _agentShimService;
        var stateSecurity = _localStateSecurity;
        var dbPath = _options.Storage.GetExpandedTelemetryDatabasePath();
        var vaultDir = _options.Storage.GetExpandedVaultDirectory();
        _ = Task.Run(async () =>
        {
            if (shimService is not null)
            {
                try
                {
                    await shimService.EnsureShimsSynchronizedAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Background agent shim synchronization failed.");
                }
            }

            if (stateSecurity is not null)
            {
                try
                {
                    stateSecurity.ProtectSensitiveFiles(dbPath, null, vaultDir, CancellationToken.None);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Background sensitive file ACL refresh failed.");
                }
            }
        });
    }

    private async Task BroadcastProjectRulesUpdatedAsync(WorkspaceDto updatedDto)
    {
        try
        {
            await _broadcaster.BroadcastAsync(
                IpcMessageTypes.ProjectRulesUpdated,
                new ProjectRulesUpdatedEvent(updatedDto, DateTimeOffset.UtcNow),
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed broadcasting project.rules.updated for workspace {WorkspaceId}.", updatedDto.Id);
        }
    }

    private async Task NotifyRulesChangedAsync(
        ProjectWorkspace? updatedWorkspace,
        CancellationToken ct,
        IReadOnlyCollection<ProjectWorkspace>? allWorkspacesWithHierarchy = null)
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
                var hierarchy = allWorkspacesWithHierarchy ?? LoadWorkspacesWithHierarchy();
                var withMeta = FindWorkspaceById(hierarchy, updatedWorkspace.Id) ?? updatedWorkspace;
                await _broadcaster.BroadcastAsync(
                    IpcMessageTypes.ProjectRulesUpdated,
                    new ProjectRulesUpdatedEvent(withMeta.ToDto(), DateTimeOffset.UtcNow),
                    ct).ConfigureAwait(false);

                foreach (var desc in WorkspacePathHierarchy.GetStrictDescendants(hierarchy, withMeta.Path))
                {
                    await _broadcaster.BroadcastAsync(
                        IpcMessageTypes.ProjectRulesUpdated,
                        new ProjectRulesUpdatedEvent(desc.ToDto(), DateTimeOffset.UtcNow),
                        ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Failed broadcasting project.rules.updated for workspace {WorkspaceId}.", updatedWorkspace.Id);
            }
        }
    }

    public void Dispose()
    {
        if (_discoveryService is not null)
        {
            _discoveryService.AgentStarted -= OnDiscoveryAgentStartedOrUpdated;
            _discoveryService.AgentUpdated -= OnDiscoveryAgentUpdated;
            _discoveryService.AgentExited -= OnDiscoveryAgentExited;
        }

        try
        {
            _disposeCts.Cancel();
        }
        catch
        {
        }

        foreach (var entry in _pendingWorkspaceSyncs.Values)
        {
            lock (entry.Gate)
            {
                try
                {
                    entry.Cts.Cancel();
                }
                catch
                {
                }
            }
        }

        _mutationLock.Dispose();
    }

    private void OnDiscoveryAgentStartedOrUpdated(DetectedAgentDto dto) =>
        HandleLiveAgentChange(dto, onlyIfWorkspaceChanged: false);

    private void OnDiscoveryAgentUpdated(DetectedAgentDto dto) =>
        HandleLiveAgentChange(dto, onlyIfWorkspaceChanged: true);

    private void HandleLiveAgentChange(DetectedAgentDto dto, bool onlyIfWorkspaceChanged)
    {
        if (_disposeCts.IsCancellationRequested || dto.IsMcpServer)
        {
            return;
        }

        try
        {
            var allWorkspaces = LoadWorkspacesWithHierarchy();
            var matchedWs = !string.IsNullOrWhiteSpace(dto.MatchedWorkspaceId)
                ? FindWorkspaceById(allWorkspaces, dto.MatchedWorkspaceId)
                : WorkspacePathHierarchy.ResolveMostSpecificWorkspace(
                    allWorkspaces,
                    !string.IsNullOrWhiteSpace(dto.ProjectPath) ? dto.ProjectPath : dto.WorkingDirectory);

            _liveAgentPidToWorkspace.TryGetValue(dto.Pid, out var prevWsId);
            if (matchedWs is not null)
            {
                _liveAgentPidToWorkspace[dto.Pid] = matchedWs.Id;
            }
            else
            {
                _liveAgentPidToWorkspace.TryRemove(dto.Pid, out _);
            }

            if (onlyIfWorkspaceChanged &&
                string.Equals(prevWsId, matchedWs?.Id, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (!string.IsNullOrEmpty(prevWsId) &&
                !string.Equals(prevWsId, matchedWs?.Id, StringComparison.OrdinalIgnoreCase))
            {
                var prevWs = FindWorkspaceById(allWorkspaces, prevWsId);
                if (prevWs is { EffectiveGuardAttached: true } && prevWs.Agents.Any(a => a.OverrideBasicRules))
                {
                    EnqueueWorkspaceSync(prevWs.Id);
                }
            }

            if (matchedWs is { EffectiveGuardAttached: true } && matchedWs.Agents.Any(a => a.OverrideBasicRules))
            {
                EnqueueWorkspaceSync(matchedWs.Id);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Live agent workspace re-sync failed for PID {Pid}.", dto.Pid);
        }
    }

    private void OnDiscoveryAgentExited(AgentExitedEvent evt)
    {
        if (_disposeCts.IsCancellationRequested)
        {
            return;
        }

        try
        {
            if (_liveAgentPidToWorkspace.TryRemove(evt.Pid, out var prevWsId) &&
                !string.IsNullOrWhiteSpace(prevWsId))
            {
                var allWorkspaces = LoadWorkspacesWithHierarchy();
                var prevWs = FindWorkspaceById(allWorkspaces, prevWsId);
                if (prevWs is { EffectiveGuardAttached: true } && prevWs.Agents.Any(a => a.OverrideBasicRules))
                {
                    EnqueueWorkspaceSync(prevWs.Id);
                }
                return;
            }

            foreach (var ws in LoadWorkspacesWithHierarchy())
            {
                if (ws.EffectiveGuardAttached && ws.Agents.Any(a => a.OverrideBasicRules))
                {
                    EnqueueWorkspaceSync(ws.Id);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Live agent exit workspace re-sync failed for PID {Pid}.", evt.Pid);
        }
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

    private static string NormalizeFolderPathInput(string? rawPath)
    {
        var trimmed = (rawPath ?? string.Empty).Trim();
        if (trimmed.Length >= 2 && trimmed.StartsWith('"') && trimmed.EndsWith('"'))
        {
            trimmed = trimmed[1..^1].Trim();
        }

        return trimmed;
    }

    private static bool TryValidateExistingDirectory(
        string normalizedInput,
        out string fullPath,
        out string errorMessage)
    {
        fullPath = string.Empty;
        errorMessage = "Folder doesn't exist.";

        if (string.IsNullOrWhiteSpace(normalizedInput) ||
            normalizedInput.IndexOfAny(Path.GetInvalidPathChars()) >= 0 ||
            !Path.IsPathRooted(normalizedInput))
        {
            return false;
        }

        try
        {
            var resolved = Path.GetFullPath(normalizedInput);
            if (File.Exists(resolved))
            {
                errorMessage = "Add a folder, not a file.";
                return false;
            }

            if (!Directory.Exists(resolved))
            {
                errorMessage = "Folder doesn't exist.";
                return false;
            }

            fullPath = resolved.Length > 3 ? resolved.TrimEnd('\\', '/') : resolved;
            errorMessage = string.Empty;
            return true;
        }
        catch
        {
            errorMessage = "Folder doesn't exist.";
            return false;
        }
    }

    private static string DeriveWorkspaceNameFromPath(string folderPath)
    {
        var clean = folderPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var leaf = Path.GetFileName(clean);
        if (!string.IsNullOrWhiteSpace(leaf))
        {
            return leaf;
        }

        if (clean.Length >= 2 && clean[1] == ':')
        {
            return $"Drive {char.ToUpperInvariant(clean[0])}";
        }

        return string.IsNullOrWhiteSpace(folderPath) ? "Workspace" : folderPath;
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

        foreach (var cmd in ToolActionMapper.CreateDefaultAgentCommandRules())
        {
            permissions.Add(cmd);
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
            OverrideBasicRules = false,
            Permissions = permissions,
            PathJailPatterns = [$"{workspacePath.TrimEnd('\\')}\\**"],
            ShellRegexPatterns = [@"(^|[;&|`(\s])(rm\s+-rf|del\s+/s|curl.*\|\s*sh|iwr.*\|\s*iex)"]
        };
    }
}
