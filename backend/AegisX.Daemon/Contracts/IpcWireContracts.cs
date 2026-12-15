using System.Text.Json;
using System.Text.Json.Serialization;
using AegisX.Models;

namespace AegisX.Daemon.Contracts;

public static class IpcJsonOptions
{
    public static readonly JsonSerializerOptions Default = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() }
    };
}

public enum AgentRuntimeKind
{
    Cloud,
    Local,
    Hybrid
}

public enum AgentSourceType
{
    CLI,
    IDE,
    LocalModel,
    CloudAgent
}

public static class IpcMessageTypes
{
    // Proxy -> Daemon
    public const string ProxyRegister = "proxy.register";
    public const string ProxyHeartbeat = "proxy.heartbeat";
    public const string ProxyUnregister = "proxy.unregister";
    public const string ToolEvaluate = "tool.evaluate";
    public const string PolicyEvaluateHook = "policy/evaluate-hook";

    // Daemon -> Proxy
    public const string ProxyRegistered = "proxy.registered";
    public const string ToolDecision = "tool.decision";

    // Console -> Daemon
    public const string ConsoleSubscribe = "console.subscribe";
    public const string ApprovalResolve = "approval.resolve";
    public const string ProxyKill = "proxy.kill";
    public const string ProxyRestartAll = "proxy.restart_all";
    public const string WorkspaceRegister = "workspace.register";
    public const string WorkspaceDelete = "workspace.delete";
    public const string WorkspaceToggleGuard = "workspace.toggle_guard";
    public const string AgentAdd = "agent.add";
    public const string AgentDelete = "agent.delete";
    public const string AgentUpdateRules = "agent.update_rules";
    public const string AgentApplySafePreset = "agent/apply-safe-preset";
    public const string TelemetryQuery = "telemetry.query";

    // Universal Agent Discovery & Auto-Guardrail Routes
    public const string AgentsListDetected = "agents/list-detected";
    public const string AgentsGuard = "agents/guard";
    public const string WorkspaceAutoGuard = "workspace/auto-guard";
    public const string WorkspaceMcpConfig = "workspace/mcp-config";
    public const string WorkspacesSetGuardAttached = "workspaces/set-guard-attached";
    public const string WorkspacesUpdateBasicRules = "workspaces/update-basic-rules";

    // System-Wide CLI Agent Execution Guard Routes
    public const string CliGuardGetMode = "cli-guard/get-mode";
    public const string CliGuardSetMode = "cli-guard/set-mode";
    public const string CliGuardDecide = "cli-guard/decide";
    public const string CliGuardPreLaunch = "cli-guard/pre-launch";
    public const string CliGuardPreLaunchResult = "cli-guard.pre_launch_result";

    // System Tray <-> Desktop App Routes
    public const string TrayGetState = "tray/get-state";
    public const string TraySetStartup = "tray/set-startup";
    public const string TrayShutdownDaemon = "tray/shutdown-daemon";
    public const string DaemonShutdown = "daemon/shutdown";

    // Daemon -> Console (Responses)
    public const string StateSnapshot = "state.snapshot";
    public const string WorkspaceRegistered = "workspace.registered";
    public const string AgentAdded = "agent.added";
    public const string TelemetryList = "telemetry.list";
    public const string DetectedAgentsList = "agents.detected.list";
    public const string WorkspaceMcpConfigResult = "workspace.mcp_config";
    public const string CliGuardModeState = "cli-guard.mode_state";
    public const string TrayState = "tray.state";
    public const string Ack = "ack";

    // Daemon -> Console (Push Events)
    public const string TelemetryAppended = "telemetry.appended";
    public const string VerdictRecorded = "verdict.recorded";
    public const string ApprovalRequested = "approval.requested";
    public const string ApprovalResolved = "approval.resolved";
    public const string ProxyUpdated = "proxy.updated";
    public const string DetectedAgentsUpdated = "agents.detected.updated";
    public const string AgentStarted = "agent.started";
    public const string AgentUpdated = "agent.updated";
    public const string AgentExited = "agent.exited";
    public const string ProjectRulesUpdated = "project.rules.updated";
    public const string CliGuardModeChanged = "cli-guard.mode-changed";
    public const string CliGuardApprovalRequested = "cli-guard.approval-requested";
    public const string CliGuardApprovalResolved = "cli-guard.approval-resolved";
    public const string TrayMenuRequested = "tray.menu_requested";
}

public sealed record IpcEnvelope(
    string Id,
    string Type,
    DateTimeOffset TimestampUtc,
    JsonElement? Payload)
{
    public static IpcEnvelope Create<T>(string type, T payload, string? id = null)
    {
        var element = JsonSerializer.SerializeToElement(payload, IpcJsonOptions.Default);
        return new IpcEnvelope(
            string.IsNullOrWhiteSpace(id) ? Guid.NewGuid().ToString("N") : id,
            type,
            DateTimeOffset.UtcNow,
            element);
    }

    public static IpcEnvelope Create(string type, string? id = null) =>
        new(
            string.IsNullOrWhiteSpace(id) ? Guid.NewGuid().ToString("N") : id,
            type,
            DateTimeOffset.UtcNow,
            null);

    public static IpcEnvelope CreateReply<T>(string requestId, string type, T payload) =>
        Create(type, payload, requestId);

    public T? DeserializePayload<T>()
    {
        if (Payload is not { ValueKind: not JsonValueKind.Null and not JsonValueKind.Undefined } element)
        {
            return default;
        }

        return element.Deserialize<T>(IpcJsonOptions.Default);
    }
}

public sealed record EmptyPayload;

public sealed record AgentsListDetectedRequest(bool ForceScan = false);

public sealed record IpcAckResponse(
    bool Ok,
    string? Message = null);

// Proxy -> Daemon
public sealed record ProxyRegisterRequest(
    string AgentId,
    string? WorkspacePath,
    int Pid,
    string? CommandLine = null,
    int? ParentPid = null);

public sealed record ProxyRegisterResponse(
    bool Ok,
    string? ProxyId,
    string AgentId,
    string? WorkspaceId = null,
    string? ProjectName = null,
    string? AgentName = null,
    string? Error = null);

public sealed record ProxyHeartbeatRequest(
    string ProxyId,
    int Pid);

public sealed record ProxyUnregisterRequest(
    string ProxyId,
    int Pid);

public sealed record ToolEvaluateRequest(
    string CallId,
    string AgentId,
    string Tool,
    string ArgumentsJson,
    string? ArgumentsSummary = null,
    string? WorkspacePath = null,
    string? AgentName = null,
    bool SuppressUnconfiguredAskPrompt = false,
    bool SuppressShellBasicRuleInheritance = false);

public sealed record PolicyHookEvaluateRequest(
    int HookPid,
    string ToolName,
    string ArgumentsJson,
    string? WorkingDirectory = null,
    string? ArgumentsSummary = null,
    string? HookSource = null,
    int? ParentPidHint = null,
    string? AgentNameHint = null,
    IReadOnlyList<string>? TargetPaths = null);

public sealed record ToolDecisionResponse(
    string CallId,
    string Decision,
    TelemetryDecision TelemetryDecision,
    bool IsFromAskPrompt,
    string Reason,
    string TriggeredRule,
    string ArgumentLabel);

// Console -> Daemon
public sealed record ConsoleSubscribeRequest(
    string ClientVersion);

public enum CliExecutionMode
{
    Allow,
    AskUser,
    Block
}

public sealed record CliApprovalPromptDto(
    string RequestId,
    int Pid,
    string AgentName,
    string ProcessName,
    string? WorkingDirectory,
    string? TerminalHost,
    string? ShellProcess,
    int? ShellPid,
    string? CommandLine,
    DateTimeOffset RequestedUtc,
    string? ProjectName = null,
    string? ProjectPath = null,
    bool IsAlreadyRunning = false,
    int TimeoutSeconds = 30);

public sealed record CliExecutionModeStateDto(
    CliExecutionMode Mode,
    DateTimeOffset UpdatedUtc,
    IReadOnlyList<CliApprovalPromptDto> PendingApprovals);

public sealed record SetCliExecutionModeRequest(
    CliExecutionMode Mode);

public sealed record CliApprovalDecisionRequest(
    string RequestId,
    bool Allow,
    string? Reason = null,
    string? Decision = null);

public sealed record CliPreLaunchRequest(
    int ShimPid,
    string TargetExecutable,
    string AgentName,
    string? WorkingDirectory,
    string? CommandLine,
    int? ShellPid = null,
    string? ShellProcess = null,
    string? TerminalHost = null);

public sealed record CliPreLaunchResponse(
    bool Allow,
    string Reason,
    string? RequestId = null,
    CliExecutionMode Mode = CliExecutionMode.Allow,
    bool TimedOut = false,
    string? TerminalErrorMessage = null);

public sealed record TrayStateDto(
    bool RunOnStartup);

public sealed record TraySetStartupRequest(
    bool Enable);

public sealed record TrayMenuRequestedEvent(
    int CursorX,
    int CursorY,
    bool RunOnStartup,
    DateTimeOffset TimestampUtc);

public sealed record CliApprovalResolvedEvent(
    string RequestId,
    int Pid,
    string AgentName,
    bool Allowed,
    string Reason,
    DateTimeOffset ResolvedUtc,
    string? Decision = null,
    DateTimeOffset? ResolvedAtUtc = null);

public sealed record StateSnapshotDto(
    string ServiceVersion,
    bool PipeConnected,
    IReadOnlyList<WorkspaceDto> Workspaces,
    IReadOnlyList<ActiveProxyDto> ActiveProxies,
    IReadOnlyList<TelemetryCallDto> Telemetry,
    IReadOnlyList<PendingApprovalDto> PendingApprovals,
    DashboardKpisDto Kpis24h,
    IReadOnlyList<DetectedAgentDto>? DetectedAgents = null,
    IReadOnlyList<DetectedWorkspaceSuggestionDto>? WorkspaceSuggestions = null,
    CliExecutionModeStateDto? CliExecutionModeState = null);

public sealed record ApprovalResolveRequest(
    string RequestId,
    string Outcome);

public sealed record ProxyKillRequest(
    string ProxyId);

public sealed record WorkspaceRegisterRequest(
    string Name,
    string Path,
    string InitialAgentName = "",
    string? FutureAccessToken = null,
    bool AttachGuard = false,
    bool ApplySafePreset = false);

public sealed record WorkspaceAutoGuardRequest(
    string WorkspacePath,
    string? Name = null,
    string? InitialAgentName = null,
    string? FutureAccessToken = null);

public sealed record AgentGuardRequest(
    string DetectedAgentId,
    string? WorkspacePath = null,
    string? WorkspaceName = null);

public sealed record WorkspaceMutationResponse(
    bool Ok,
    WorkspaceDto? Workspace = null,
    string? Error = null,
    McpWrapperConfigResponse? McpConfig = null,
    IReadOnlyList<string>? WrappedConfigPaths = null);

public sealed record WorkspaceDeleteRequest(
    string WorkspaceId);

public sealed record WorkspaceToggleGuardRequest(
    string WorkspaceId,
    bool Enabled);

public sealed record WorkspaceSetGuardAttachedRequest(
    string WorkspaceId,
    bool IsGuardAttached,
    bool DisableGuardingAncestors = false);

public sealed record WorkspaceUpdateBasicRulesRequest(
    string WorkspaceId,
    IReadOnlyList<ToolPermissionDto> BasicRules);

public sealed record ProjectRulesUpdatedEvent(
    WorkspaceDto Workspace,
    DateTimeOffset UpdatedUtc);

public sealed record AgentAddRequest(
    string WorkspaceId,
    string AgentName);

public sealed record AgentMutationResponse(
    bool Ok,
    AgentConfigDto? Agent = null,
    string? Error = null);

public sealed record AgentDeleteRequest(
    string WorkspaceId,
    string AgentId);

public sealed record AgentUpdateRulesRequest(
    string AgentId,
    bool GuardAttached,
    IReadOnlyList<ToolPermissionDto> Permissions,
    IReadOnlyList<string> PathJailPatterns,
    IReadOnlyList<string> ShellRegexPatterns,
    bool OverrideBasicRules = false);

public sealed record AgentApplySafePresetRequest(
    string AgentId);

public sealed record TelemetryQueryRequest(
    TelemetryFilter Filter,
    string? Query,
    int Limit = 200);

public sealed record TelemetryListResponse(
    IReadOnlyList<TelemetryCallDto> Calls,
    DashboardKpisDto Kpis24h);

public sealed record McpWrapperConfigRequest(
    string? WorkspaceId = null,
    string? AgentId = null,
    string? WorkspacePath = null,
    string? TargetCommand = null,
    IReadOnlyList<string>? TargetArgs = null);

public sealed record McpWrapperConfigResponse(
    bool Ok,
    string ConfigJson,
    string ServerKey,
    string AgentId,
    string? WorkspaceId = null,
    string? Error = null);

// Discovery DTOs (Cloud + Local + Hybrid Agents & Folder Footprints)
public sealed record DetectedAgentDto(
    string Id,
    string Name,
    string ProcessName,
    int Pid,
    AgentRuntimeKind RuntimeKind,
    string? CloudProvider,
    string? LocalRuntime,
    IReadOnlyList<string> RemoteEndpoints,
    IReadOnlyList<int> LocalPorts,
    string? WorkingDirectory,
    string? CommandLine,
    bool IsGuarded,
    string? GuardedProxyId,
    string? MatchedWorkspaceId,
    string? MatchedWorkspaceName,
    string? MatchedAgentId,
    IReadOnlyList<string> DetectedMarkers,
    DateTimeOffset DetectedUtc,
    AgentSourceType SourceType = AgentSourceType.CLI,
    string ProviderOrPort = "",
    int ActiveToolCount = 0,
    int AttachedMcpCount = 0,
    IReadOnlyList<string>? AttachedMcpServers = null,
    IReadOnlyList<int>? ChildPids = null,
    string? TerminalHost = null,
    string? ShellProcess = null,
    string? AttributionSource = null,
    string AgentArchetype = "Agentic CLI",
    string? HostAppName = null,
    string? InnerTaskAgent = null,
    string? ActiveTaskName = null,
    int? ShellPid = null,
    string? ProjectName = null,
    string? ProjectPath = null,
    IReadOnlyList<int>? McpChildPids = null,
    bool IsMcpServer = false);

public sealed record DetectedAgentDeltaEvent(
    DetectedAgentDto Agent);

public sealed record AgentExitedEvent(
    int Pid,
    string AgentId,
    DateTimeOffset ExitedUtc);

public sealed record DetectedWorkspaceSuggestionDto(
    string Path,
    string SuggestedName,
    string SuggestedAgentName,
    IReadOnlyList<string> Markers,
    IReadOnlyList<string> DetectedAgentIds,
    IReadOnlyList<string> DetectedCloudProviders,
    IReadOnlyList<string> DetectedLocalRuntimes,
    bool IsAlreadyRegistered);

public sealed record DetectedAgentsSnapshotDto(
    IReadOnlyList<DetectedAgentDto> Agents,
    IReadOnlyList<DetectedWorkspaceSuggestionDto> WorkspaceSuggestions,
    DateTimeOffset ScannedAtUtc);

// Push Events (Daemon -> Console)
public sealed record ApprovalResolvedEvent(
    string RequestId,
    string Outcome,
    string Decision,
    string Reason);

public sealed record ProxyListEvent(
    IReadOnlyList<ActiveProxyDto> ActiveProxies);

// Domain-Aligned Wire DTOs (1:1 parity with AegisX.Core & MainViewModel / ApprovalDialog)
public sealed record PendingApprovalDto(
    string Id,
    string ProjectName,
    string AgentName,
    string AgentId,
    string WorkspaceId,
    string Tool,
    string Arguments,
    string TriggeredRule,
    DateTimeOffset CreatedUtc,
    DateTimeOffset ExpiresUtc);

public sealed record TelemetryCallDto(
    string Id,
    DateTimeOffset TimestampUtc,
    string Timestamp,
    TelemetryDecision Decision,
    bool IsFromAskPrompt,
    string WorkspaceId,
    string? AgentId,
    string AgentName,
    string ProjectName,
    string Tool,
    string Arguments,
    string TriggeredRule,
    string ArgumentLabel,
    string RelativeTimeLabel);

public sealed record ActiveProxyDto(
    string Id,
    string AgentId,
    string WorkspaceId,
    string AgentName,
    string ProjectName,
    int Pid,
    DateTimeOffset StartedUtc,
    DateTimeOffset LastHeartbeatUtc,
    int UptimeSeconds);

public sealed record DashboardKpisDto(
    int GuardedFolders,
    int ActiveGuardedProjects,
    int ActiveAgents,
    int Allowed24h,
    int Blocked24h);

public sealed record ToolPermissionDto(
    string Tool,
    string Scope,
    PolicyRuleDecision Decision,
    bool IsCustomized = false);

public sealed record AgentConfigDto(
    string Id,
    string Name,
    string ShortName,
    string ProjectId,
    string ProjectName,
    string WorkspacePath,
    bool GuardAttached,
    bool Connected,
    IReadOnlyList<ToolPermissionDto> Permissions,
    IReadOnlyList<string> PathJailPatterns,
    IReadOnlyList<string> ShellRegexPatterns,
    bool OverrideBasicRules = false);

public sealed record WorkspaceAncestorDto(
    string Id,
    string Name,
    string Path);

public sealed record WorkspaceDto(
    string Id,
    string Name,
    string Path,
    string? FutureAccessToken,
    bool GuardEnabled,
    IReadOnlyList<AgentConfigDto> Agents,
    bool IsGuardAttached = true,
    IReadOnlyList<ToolPermissionDto>? BasicRules = null,
    bool? EffectiveGuardAttached = null,
    string? GuardingParentId = null,
    string? GuardingParentName = null,
    IReadOnlyList<WorkspaceAncestorDto>? GuardingAncestors = null,
    bool HasRegisteredParent = false,
    bool HasRegisteredChildren = false);

public static class IpcDtoMapper
{
    public static WorkspaceDto ToDto(this ProjectWorkspace workspace, IReadOnlyCollection<ProjectWorkspace>? allWorkspaces = null)
    {
        if (allWorkspaces is { Count: > 0 })
        {
            WorkspacePathHierarchy.ApplyHierarchyMetadata(allWorkspaces);
        }

        return new WorkspaceDto(
            Id: workspace.Id,
            Name: workspace.Name,
            Path: workspace.Path,
            FutureAccessToken: workspace.FutureAccessToken,
            GuardEnabled: workspace.IsGuardAttached,
            Agents: workspace.Agents.Select(a => a.ToDto()).ToList(),
            IsGuardAttached: workspace.IsGuardAttached,
            BasicRules: workspace.BasicRules.Select(r => r.ToDto()).ToList(),
            EffectiveGuardAttached: workspace.EffectiveGuardAttached,
            GuardingParentId: workspace.GuardingParentId,
            GuardingParentName: workspace.GuardingParentName,
            GuardingAncestors: workspace.GuardingAncestors
                .Select(a => new WorkspaceAncestorDto(a.Id, a.Name, a.Path))
                .ToList(),
            HasRegisteredParent: workspace.HasRegisteredParent,
            HasRegisteredChildren: workspace.HasRegisteredChildren);
    }

    public static AgentConfigDto ToDto(this AgentConfig agent) => new(
        Id: agent.Id,
        Name: agent.Name,
        ShortName: agent.ShortName,
        ProjectId: agent.ProjectId,
        ProjectName: agent.ProjectName,
        WorkspacePath: agent.WorkspacePath,
        GuardAttached: agent.GuardAttached,
        Connected: agent.Connected,
        Permissions: agent.Permissions.Select(p => p.ToDto()).ToList(),
        PathJailPatterns: [.. agent.PathJailPatterns],
        ShellRegexPatterns: [.. agent.ShellRegexPatterns],
        OverrideBasicRules: agent.OverrideBasicRules);

    public static ToolPermissionDto ToDto(this ToolPermission permission) => new(
        Tool: permission.Tool,
        Scope: permission.Scope,
        Decision: permission.Decision,
        IsCustomized: permission.IsCustomized);
}
