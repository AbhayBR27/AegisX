using System.Collections.Frozen;
using System.Collections.Immutable;
using AegisX.Models;

namespace AegisX.Daemon.Contracts;

public sealed record ApprovalOutcomeResult(
    bool Approved,
    bool IsFromAskPrompt,
    string Outcome,
    string Reason,
    string TriggeredRule,
    string ArgumentLabel);

public sealed record CompiledAgentRuleEntry(
    ProjectWorkspace Workspace,
    AgentConfig Agent,
    FrozenDictionary<string, ToolPermission> PermissionsByTool,
    ImmutableArray<string> PathJailPatterns,
    ImmutableArray<string> ShellRegexPatterns);

public sealed record RuleCacheSnapshot(
    long Version,
    bool IsTamperedDenyAll,
    string? IntegrityError,
    DateTimeOffset LoadedAtUtc,
    ImmutableArray<ProjectWorkspace> Workspaces,
    FrozenDictionary<string, ProjectWorkspace> WorkspacesById,
    FrozenDictionary<string, CompiledAgentRuleEntry> AgentsById,
    FrozenDictionary<string, ProjectWorkspace>? WorkspacesByCanonicalPath = null)
{
    public FrozenDictionary<string, ProjectWorkspace> WorkspacesByCanonicalPathMap =>
        WorkspacesByCanonicalPath ?? FrozenDictionary<string, ProjectWorkspace>.Empty;

    public static RuleCacheSnapshot EmptyDenyAll(string reason, long version = 0) => new(
        Version: version,
        IsTamperedDenyAll: true,
        IntegrityError: reason,
        LoadedAtUtc: DateTimeOffset.UtcNow,
        Workspaces: ImmutableArray<ProjectWorkspace>.Empty,
        WorkspacesById: FrozenDictionary<string, ProjectWorkspace>.Empty,
        AgentsById: FrozenDictionary<string, CompiledAgentRuleEntry>.Empty,
        WorkspacesByCanonicalPath: FrozenDictionary<string, ProjectWorkspace>.Empty);

    public ProjectWorkspace? ResolveMostSpecificWorkspace(string? targetPath) =>
        WorkspacePathHierarchy.ResolveMostSpecificWorkspace(Workspaces, targetPath);
}

public interface IRuleSnapshotCache
{
    RuleCacheSnapshot Current { get; }

    RuleCacheSnapshot ReloadFromStore();

    void MarkTamperedDenyAll(string reason);
}

public interface IPolicyEvaluationService
{
    Task<ToolDecisionResponse> EvaluateToolCallAsync(
        ToolEvaluateRequest request,
        CancellationToken ct = default);
}

public interface IApprovalQueueService
{
    IReadOnlyList<PendingApprovalDto> GetPendingApprovals();

    Task<ApprovalOutcomeResult> RequestApprovalAsync(
        PendingApprovalDto request,
        CancellationToken ct = default);

    Task<IpcAckResponse> ResolveAsync(
        string requestId,
        string outcome,
        CancellationToken ct = default);
}

public interface IWorkspacePolicyService
{
    Task<StateSnapshotDto> GetStateSnapshotAsync(CancellationToken ct = default);

    Task<WorkspaceMutationResponse> RegisterWorkspaceAsync(
        WorkspaceRegisterRequest request,
        CancellationToken ct = default);

    Task<WorkspaceMutationResponse> AutoGuardWorkspaceAsync(
        WorkspaceAutoGuardRequest request,
        CancellationToken ct = default);

    Task<WorkspaceMutationResponse> GuardDetectedAgentAsync(
        AgentGuardRequest request,
        CancellationToken ct = default);

    Task<McpWrapperConfigResponse> GenerateMcpWrapperConfigAsync(
        McpWrapperConfigRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> DeleteWorkspaceAsync(
        WorkspaceDeleteRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> ToggleWorkspaceGuardAsync(
        WorkspaceToggleGuardRequest request,
        CancellationToken ct = default);

    Task<WorkspaceMutationResponse> SetWorkspaceGuardAttachedAsync(
        WorkspaceSetGuardAttachedRequest request,
        CancellationToken ct = default);

    Task<WorkspaceMutationResponse> UpdateWorkspaceBasicRulesAsync(
        WorkspaceUpdateBasicRulesRequest request,
        CancellationToken ct = default);

    Task<AgentMutationResponse> AddAgentAsync(
        AgentAddRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> DeleteAgentAsync(
        AgentDeleteRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> UpdateAgentRulesAsync(
        AgentUpdateRulesRequest request,
        CancellationToken ct = default);

    Task<WorkspaceMutationResponse> ApplySafePresetAsync(
        AgentApplySafePresetRequest request,
        CancellationToken ct = default);

    Task CancelAndDrainPendingWorkspaceSyncsAsync(CancellationToken ct = default) => Task.CompletedTask;
}

public interface IProxyLifecycleService
{
    Task<ProxyRegisterResponse> RegisterProxyAsync(
        ProxyRegisterRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> HeartbeatAsync(
        ProxyHeartbeatRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> UnregisterProxyAsync(
        ProxyUnregisterRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> KillProxyAsync(
        ProxyKillRequest request,
        CancellationToken ct = default);

    Task<IpcAckResponse> RestartAllProxiesAsync(CancellationToken ct = default);

    Task<IReadOnlyList<ActiveProxyDto>> ListActiveProxiesAsync(CancellationToken ct = default);
}

public interface ITelemetryQueryService
{
    Task<TelemetryListResponse> QueryAsync(
        TelemetryQueryRequest request,
        CancellationToken ct = default);
}

public interface IAgentDiscoveryService
{
    event Action<DetectedAgentDto>? AgentStarted;
    event Action<DetectedAgentDto>? AgentUpdated;
    event Action<AgentExitedEvent>? AgentExited;

    bool HasCompletedInitialScan { get; }

    DetectedAgentsSnapshotDto GetCachedSnapshot();

    Task<DetectedAgentsSnapshotDto> ScanAsync(CancellationToken ct = default);

    Task RefreshGuardedStateAsync(CancellationToken ct = default);

    void EvictTerminatedAgent(int pid) { }
}

public interface ICliExecutionGuardService
{
    CliExecutionMode CurrentMode { get; }

    CliExecutionModeStateDto GetModeState();

    Task InitializeAsync(CancellationToken ct = default);

    Task<CliExecutionModeStateDto> SetModeAsync(CliExecutionMode mode, CancellationToken ct = default);

    Task<IpcAckResponse> DecidePendingAsync(CliApprovalDecisionRequest request, CancellationToken ct = default);

    Task<IpcAckResponse> DecideAsync(CliApprovalDecisionRequest request, CancellationToken ct = default) =>
        DecidePendingAsync(request, ct);

    Task<CliPreLaunchResponse> EvaluatePreLaunchAsync(CliPreLaunchRequest request, CancellationToken ct = default);

    Task EvaluateDiscoveredAgentsAsync(IReadOnlyList<DetectedAgentDto> currentAgents, CancellationToken ct = default);

    void BeginShutdown() { }

    bool IsBlockedPid(int pid);

    event Action<CliExecutionMode>? ModeChanged;
}

public interface IIpcEventBroadcaster
{
    Task BroadcastAsync<T>(
        string messageType,
        T payload,
        CancellationToken ct = default);
}

public interface IProjectFolderGuardWatcher
{
    Task SyncWatchersAsync(CancellationToken ct = default);
}

public interface IWorkspaceOsGuard
{
    Task SyncWorkspaceAsync(ProjectWorkspace workspace, CancellationToken ct = default);

    Task ClearWorkspaceAsync(string canonicalPath, CancellationToken ct = default);

    Task SyncAllWorkspacesAsync(IReadOnlyCollection<ProjectWorkspace> workspaces, CancellationToken ct = default);

    Task SyncWorkspaceTreeAsync(
        IReadOnlyCollection<ProjectWorkspace> allWorkspaces,
        IReadOnlyCollection<string>? targetWorkspaceIds = null,
        CancellationToken ct = default) =>
        SyncAllWorkspacesAsync(allWorkspaces, ct);

    Task ClearAllWorkspacesAsync(IReadOnlyCollection<ProjectWorkspace> workspaces, CancellationToken ct = default) =>
        Task.CompletedTask;

    void ProtectStateDirectory(string stateDirectory) { }
}

public interface IAgentShimService
{
    Task EnsureShimsSynchronizedAsync(CancellationToken ct = default);
}

public interface IProcessTokenInspector
{
    bool IsProcessTokenRestricted(int pid);
}
