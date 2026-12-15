using System.Collections.Concurrent;
using System.IO;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Native;
using AegisX.Models;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

/// <summary>
/// Enforces the system-wide CLI agent execution policy (Allow, AskUser, Block) across all
/// detected <c>Agentic CLI</c> processes with SQLite persistence, Win32 suspend/resume/console
/// error injection, and ancestor-inheriting <c>(Pid, CreateTimeUtc)</c> approval decisions.
/// </summary>
public sealed class CliExecutionGuardService : ICliExecutionGuardService
{
    private const string SettingKey = "CliAgentExecutionMode";
    private const string ArchetypeCli = "Agentic CLI";
    private const int MaxAncestorWalkDepth = 16;
    private static readonly TimeSpan DefaultApprovalTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ConsoleCooldown = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan TerminatedPidCooldown = TimeSpan.FromSeconds(3);

    private static readonly HashSet<string> TerminalShellNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "windowsterminal",
        "wt",
        "openconsole",
        "conhost",
        "pwsh",
        "powershell",
        "cmd",
        "bash",
        "sh",
        "zsh",
        "fish",
        "wsl",
        "wslhost"
    };

    private readonly record struct ProcessInstanceKey(int Pid, DateTimeOffset CreateTimeUtc);

    private sealed class PendingCliApprovalEntry
    {
        public required CliApprovalPromptDto Prompt { get; init; }
        public required ProcessInstanceKey ProcessKey { get; init; }
        public required IReadOnlyList<int> ChildPids { get; init; }
        public string? WorkspaceId { get; init; }
        public string? AgentId { get; init; }
        public string? ProjectName { get; init; }
        public (int ShellPid, string AgentFamily)? ShellAgentKey { get; init; }
        public DetectedAgentDto? SourceAgent { get; init; }
        public TaskCompletionSource<CliPreLaunchResponse>? HeldLaunchCompletion { get; set; }
        public CancellationTokenSource TimeoutCts { get; } = new();
        public int DecisionClaimed;
        public bool IsHeldLaunch { get; init; }
    }

    private sealed record GuardAuditItem(
        TelemetryCallRecord Record,
        TelemetryCallDto Dto);

    private readonly SqliteConnectionFactory? _connectionFactory;
    private readonly IProcessExecutionController _processController;
    private readonly IAgentDiscoveryService? _discoveryService;
    private readonly ITelemetryAuditChannel? _auditChannel;
    private readonly IIpcEventBroadcaster? _broadcaster;
    private readonly ILogger<CliExecutionGuardService> _logger;
    private readonly TimeSpan _approvalTimeout;

    private readonly object _sync = new();
    private readonly Dictionary<ProcessInstanceKey, byte> _allowedKeys = new();
    private readonly Dictionary<ProcessInstanceKey, byte> _blockedKeys = new();
    private readonly HashSet<ProcessInstanceKey> _cliRootKeys = new();
    private readonly HashSet<(int Pid, long CreateTimeTicks)> _knownShellInstances = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), DateTimeOffset> _handledBlockedInstances = new();
    private readonly ConcurrentDictionary<int, DateTimeOffset> _recentTerminatedPids = new();
    private readonly ConcurrentDictionary<(int? ShellPid, string AgentName), DateTimeOffset> _consoleNotifyCooldowns = new();
    private readonly Dictionary<string, PendingCliApprovalEntry> _pendingByRequestId = new(StringComparer.Ordinal);
    private readonly Dictionary<ProcessInstanceKey, PendingCliApprovalEntry> _pendingByProcessKey = new();
    private readonly Dictionary<(int ShellPid, string AgentFamily), PendingCliApprovalEntry> _pendingByShellAgent = new();
    private readonly Dictionary<int, PendingCliApprovalEntry> _pendingChildPids = new();

    private CliExecutionMode _currentMode = CliExecutionMode.Allow;
    private DateTimeOffset _updatedUtc = DateTimeOffset.UtcNow;
    private volatile bool _isShuttingDown;

    public CliExecutionGuardService(
        IProcessExecutionController processController,
        ILogger<CliExecutionGuardService> logger,
        SqliteConnectionFactory? connectionFactory = null,
        IAgentDiscoveryService? discoveryService = null,
        ITelemetryAuditChannel? auditChannel = null,
        IIpcEventBroadcaster? broadcaster = null,
        TimeSpan? approvalTimeout = null)
    {
        _processController = processController ?? throw new ArgumentNullException(nameof(processController));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _connectionFactory = connectionFactory;
        _discoveryService = discoveryService;
        _auditChannel = auditChannel;
        _broadcaster = broadcaster;
        _approvalTimeout = approvalTimeout is { } customTimeout && customTimeout > TimeSpan.Zero
            ? customTimeout
            : DefaultApprovalTimeout;
    }

    private int TimeoutSeconds => Math.Max(1, (int)Math.Ceiling(_approvalTimeout.TotalSeconds));

    public event Action<CliExecutionMode>? ModeChanged;

    public CliExecutionMode CurrentMode
    {
        get
        {
            lock (_sync)
            {
                return _currentMode;
            }
        }
    }

    public CliExecutionModeStateDto GetModeState()
    {
        lock (_sync)
        {
            var pending = _pendingByRequestId.Values
                .OrderBy(e => e.Prompt.RequestedUtc)
                .Select(e => e.Prompt)
                .ToList();
            return new CliExecutionModeStateDto(_currentMode, _updatedUtc, pending);
        }
    }

    public bool IsBlockedPid(int pid) =>
        _recentTerminatedPids.TryGetValue(pid, out var at) &&
        (DateTimeOffset.UtcNow - at) < TimeSpan.FromSeconds(5);

    public void BeginShutdown()
    {
        _isShuttingDown = true;
        var now = DateTimeOffset.UtcNow;
        var toResume = new List<PendingCliApprovalEntry>();
        var resolvedEvents = new List<CliApprovalResolvedEvent>();

        lock (_sync)
        {
            foreach (var entry in _pendingByRequestId.Values.ToList())
            {
                if (Interlocked.Exchange(ref entry.DecisionClaimed, 1) != 0)
                {
                    continue;
                }

                RemovePendingLocked(entry);
                toResume.Add(entry);
                resolvedEvents.Add(BuildResolvedEvent(
                    entry.Prompt.RequestId,
                    entry.Prompt.Pid,
                    entry.Prompt.AgentName,
                    allowed: true,
                    reason: "shutdown",
                    now));
            }
        }

        foreach (var entry in toResume)
        {
            if (entry.HeldLaunchCompletion is { } tcs)
            {
                tcs.TrySetResult(new CliPreLaunchResponse(
                    Allow: true,
                    Reason: "shutdown",
                    RequestId: entry.Prompt.RequestId,
                    Mode: CliExecutionMode.Allow));
            }
            else
            {
                ResumeProcessAndChildren(entry.Prompt.Pid, entry.ChildPids);
            }
        }

        if (resolvedEvents.Count > 0 && _broadcaster is not null)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await BroadcastResolvedEventsAsync(resolvedEvents, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                }
            });
        }
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        if (_connectionFactory is null)
        {
            return;
        }

        try
        {
            using var conn = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await EnsureSettingsTableAsync(conn, ct).ConfigureAwait(false);

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT value, updated_utc FROM daemon_settings WHERE key = $key LIMIT 1;";
            cmd.Parameters.AddWithValue("$key", SettingKey);

            using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var rawValue = reader.IsDBNull(0) ? null : reader.GetString(0);
                var rawUpdated = reader.IsDBNull(1) ? null : reader.GetString(1);

                if (Enum.TryParse<CliExecutionMode>(rawValue, ignoreCase: true, out var parsed))
                {
                    lock (_sync)
                    {
                        _currentMode = parsed;
                        if (DateTimeOffset.TryParse(rawUpdated, out var dt))
                        {
                            _updatedUtc = dt.ToUniversalTime();
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed loading persisted CLI execution mode; defaulting to Allow.");
        }
    }

    public async Task<CliExecutionModeStateDto> SetModeAsync(CliExecutionMode mode, CancellationToken ct = default)
    {
        if (_isShuttingDown)
        {
            return GetModeState();
        }

        var now = DateTimeOffset.UtcNow;
        var resolvedEvents = new List<CliApprovalResolvedEvent>();
        var auditItems = new List<GuardAuditItem>();
        var evictedPids = new List<int>();
        var pendingToTerminate = new List<(PendingCliApprovalEntry Entry, string Message)>();
        var pendingToResume = new List<PendingCliApprovalEntry>();
        var existingToPromptAndSuspend = new List<PendingCliApprovalEntry>();
        var activeCliToTerminate = new List<(DetectedAgentDto Agent, string Message)>();

        await PersistModeAsync(mode, now, ct).ConfigureAwait(false);

        lock (_sync)
        {
            _currentMode = mode;
            _updatedUtc = now;

            if (mode == CliExecutionMode.AskUser)
            {
                // Sweep all active PrimaryAgent + Agentic CLI sessions: suspend and prompt "keep running?"
                var snapshotAgents = _discoveryService?.GetCachedSnapshot().Agents ?? [];
                RecordKnownShellPidsLocked(snapshotAgents);
                var batchChildPids = CollectAllNonMcpChildPids(snapshotAgents);

                foreach (var agent in snapshotAgents)
                {
                    if (!IsTargetCliAgent(agent) || batchChildPids.Contains(agent.Pid))
                    {
                        continue;
                    }

                    var liveCreateTime = _processController.GetProcessCreateTimeUtc(agent.Pid);
                    if (liveCreateTime is null)
                    {
                        continue;
                    }

                    var key = new ProcessInstanceKey(agent.Pid, liveCreateTime.Value);
                    _cliRootKeys.Add(key);

                    if (IsAlreadyPendingLocked(agent.Pid, key, agent.ShellPid, agent.Name, agent.ProcessName))
                    {
                        continue;
                    }

                    var nonMcpChildren = GetNonMcpChildPids(agent);
                    _allowedKeys.Remove(key);
                    foreach (int childPid in nonMcpChildren)
                    {
                        _allowedKeys.Remove(BuildProcessKey(childPid));
                    }

                    var entry = BuildPendingEntryFromAgent(agent, key, nonMcpChildren, now, isAlreadyRunning: true);
                    RegisterPendingLocked(entry);
                    existingToPromptAndSuspend.Add(entry);
                }
            }
            else if (mode == CliExecutionMode.Allow)
            {
                foreach (var entry in _pendingByRequestId.Values.ToList())
                {
                    if (Interlocked.Exchange(ref entry.DecisionClaimed, 1) != 0)
                    {
                        continue;
                    }

                    RemovePendingLocked(entry);
                    if (entry.ProcessKey.Pid > 4)
                    {
                        _cliRootKeys.Add(entry.ProcessKey);
                        RegisterAllowedProcessTreeLocked(entry.Prompt.Pid, entry.ChildPids);
                    }
                    pendingToResume.Add(entry);
                    resolvedEvents.Add(BuildResolvedEvent(
                        entry.Prompt.RequestId,
                        entry.Prompt.Pid,
                        entry.Prompt.AgentName,
                        allowed: true,
                        reason: "policy_allow",
                        now));
                    auditItems.Add(BuildAuditItem(
                        entry.WorkspaceId,
                        entry.AgentId,
                        entry.Prompt.AgentName,
                        entry.ProjectName ?? ResolveProjectLabel(entry.Prompt.WorkingDirectory),
                        entry.Prompt.CommandLine ?? entry.Prompt.ProcessName,
                        TelemetryDecision.Allowed,
                        isFromAskPrompt: true,
                        triggeredRule: "CLI Execution Policy (Switched to Allow)"));
                }
            }
            else if (mode == CliExecutionMode.Block)
            {
                foreach (var entry in _pendingByRequestId.Values.ToList())
                {
                    if (Interlocked.Exchange(ref entry.DecisionClaimed, 1) != 0)
                    {
                        continue;
                    }

                    RemovePendingLocked(entry);
                    if (!entry.IsHeldLaunch)
                    {
                        long? pendingCreateTicks = entry.ProcessKey.CreateTimeUtc != DateTimeOffset.MinValue
                            ? entry.ProcessKey.CreateTimeUtc.UtcTicks
                            : _processController.GetProcessCreateTimeUtc(entry.Prompt.Pid)?.UtcTicks;
                        MarkBlockedTreeHandledLocked(entry.Prompt.Pid, pendingCreateTicks, entry.ChildPids, now);
                    }
                    pendingToTerminate.Add((entry, BuildPolicySwitchBlockedMessage(entry.Prompt.AgentName)));
                    resolvedEvents.Add(BuildResolvedEvent(
                        entry.Prompt.RequestId,
                        entry.Prompt.Pid,
                        entry.Prompt.AgentName,
                        allowed: false,
                        reason: "policy_block",
                        now));
                    auditItems.Add(BuildAuditItem(
                        entry.WorkspaceId,
                        entry.AgentId,
                        entry.Prompt.AgentName,
                        entry.ProjectName ?? ResolveProjectLabel(entry.Prompt.WorkingDirectory),
                        entry.Prompt.CommandLine ?? entry.Prompt.ProcessName,
                        TelemetryDecision.Blocked,
                        isFromAskPrompt: true,
                        triggeredRule: "CLI Execution Policy (Block)"));
                }

                var snapshotAgents = _discoveryService?.GetCachedSnapshot().Agents ?? [];
                RecordKnownShellPidsLocked(snapshotAgents);
                foreach (var agent in snapshotAgents)
                {
                    if (!IsTargetCliAgent(agent))
                    {
                        continue;
                    }

                    // Skip double-killing if already handled as pending above.
                    if (pendingToTerminate.Any(p => p.Entry.Prompt.Pid == agent.Pid))
                    {
                        continue;
                    }

                    var liveCreateTime = _processController.GetProcessCreateTimeUtc(agent.Pid);
                    if (liveCreateTime is null)
                    {
                        // Process already exited / tombstone; mark raw PID cooldown so no console spam occurs.
                        _recentTerminatedPids[agent.Pid] = now;
                        continue;
                    }

                    var nonMcpChildren = GetNonMcpChildPids(agent);
                    if (IsInstanceOrTreeAlreadyHandledLocked(agent.Pid, liveCreateTime.Value.UtcTicks, nonMcpChildren, now))
                    {
                        continue;
                    }

                    var key = new ProcessInstanceKey(agent.Pid, liveCreateTime.Value);
                    _allowedKeys.Remove(key);
                    MarkBlockedTreeHandledLocked(agent.Pid, liveCreateTime.Value.UtcTicks, nonMcpChildren, now);

                    activeCliToTerminate.Add((agent, BuildPolicySwitchBlockedMessage(agent.Name)));
                    auditItems.Add(BuildAuditItem(
                        agent.MatchedWorkspaceId,
                        agent.MatchedAgentId ?? agent.Id,
                        agent.Name,
                        agent.MatchedWorkspaceName ?? ResolveProjectLabel(agent.WorkingDirectory),
                        agent.CommandLine ?? agent.ProcessName,
                        TelemetryDecision.Blocked,
                        isFromAskPrompt: false,
                        triggeredRule: "CLI Execution Policy (Block)"));
                }
            }
        }

        // Execute OS process operations & broadcasts outside the lock.
        foreach (var entry in pendingToResume)
        {
            if (entry.HeldLaunchCompletion is { } tcs)
            {
                tcs.TrySetResult(new CliPreLaunchResponse(
                    Allow: true,
                    Reason: "policy_allow",
                    RequestId: entry.Prompt.RequestId,
                    Mode: CliExecutionMode.Allow));
            }
            else
            {
                ResumeProcessAndChildren(entry.Prompt.Pid, entry.ChildPids);
            }
        }

        foreach (var (entry, message) in pendingToTerminate)
        {
            if (entry.HeldLaunchCompletion is { } tcs)
            {
                tcs.TrySetResult(new CliPreLaunchResponse(
                    Allow: false,
                    Reason: "policy_block",
                    RequestId: entry.Prompt.RequestId,
                    Mode: CliExecutionMode.Block,
                    TerminalErrorMessage: message));
            }
            else
            {
                ExecuteBlockedTermination(entry.Prompt.Pid, entry.ChildPids, entry.Prompt.ShellPid, entry.Prompt.AgentName, message, now);
                evictedPids.Add(entry.Prompt.Pid);
            }
        }

        foreach (var (agent, message) in activeCliToTerminate)
        {
            ExecuteBlockedTermination(agent.Pid, GetNonMcpChildPids(agent), agent.ShellPid, agent.Name, message, now);
            evictedPids.Add(agent.Pid);
        }

        foreach (int pid in evictedPids.Distinct())
        {
            _discoveryService?.EvictTerminatedAgent(pid);
        }

        var state = GetModeState();
        await RecordAuditItemsAsync(auditItems, ct).ConfigureAwait(false);
        await BroadcastResolvedEventsAsync(resolvedEvents, ct).ConfigureAwait(false);
        await BroadcastSafeAsync(IpcMessageTypes.CliGuardModeChanged, state, ct).ConfigureAwait(false);

        foreach (var entry in existingToPromptAndSuspend)
        {
            if (_isShuttingDown)
            {
                break;
            }

            SuspendProcessAndChildren(entry.Prompt.Pid, entry.ChildPids);
            StartPendingTimeoutWatcher(entry);
            await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalRequested, entry.Prompt, ct).ConfigureAwait(false);
        }

        try { ModeChanged?.Invoke(mode); } catch { }

        return state;
    }

    public Task<IpcAckResponse> DecidePendingAsync(CliApprovalDecisionRequest request, CancellationToken ct = default) =>
        DecideAsync(request, ct);

    public async Task<IpcAckResponse> DecideAsync(CliApprovalDecisionRequest request, CancellationToken ct = default)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.RequestId))
        {
            return new IpcAckResponse(false, "RequestId is required.");
        }

        bool effectiveAllow = ResolveEffectiveAllow(request);
        PendingCliApprovalEntry? entry;
        var now = DateTimeOffset.UtcNow;
        bool isDismissed = string.Equals(request.Reason, "dismissed", StringComparison.OrdinalIgnoreCase);
        string resolvedReason = effectiveAllow
            ? (!string.IsNullOrWhiteSpace(request.Reason) ? request.Reason! : "user_allowed")
            : isDismissed
                ? "dismissed"
                : (!string.IsNullOrWhiteSpace(request.Reason) ? request.Reason! : "user_denied");

        lock (_sync)
        {
            if (!_pendingByRequestId.TryGetValue(request.RequestId, out entry) ||
                Interlocked.Exchange(ref entry.DecisionClaimed, 1) != 0)
            {
                return new IpcAckResponse(false, $"CLI approval request '{request.RequestId}' was already resolved or expired.");
            }

            RemovePendingLocked(entry);

            if (effectiveAllow)
            {
                if (entry.ProcessKey.Pid > 4)
                {
                    _cliRootKeys.Add(entry.ProcessKey);
                    RegisterAllowedProcessTreeLocked(entry.Prompt.Pid, entry.ChildPids);
                }
            }
            else if (!entry.IsHeldLaunch)
            {
                long? createTicks = entry.ProcessKey.CreateTimeUtc != DateTimeOffset.MinValue
                    ? entry.ProcessKey.CreateTimeUtc.UtcTicks
                    : _processController.GetProcessCreateTimeUtc(entry.Prompt.Pid)?.UtcTicks;
                MarkBlockedTreeHandledLocked(entry.Prompt.Pid, createTicks, entry.ChildPids, now);
            }
        }

        bool evicted = false;
        GuardAuditItem auditItem;

        if (effectiveAllow)
        {
            if (entry.HeldLaunchCompletion is { } tcs)
            {
                tcs.TrySetResult(new CliPreLaunchResponse(
                    Allow: true,
                    Reason: resolvedReason,
                    RequestId: entry.Prompt.RequestId,
                    Mode: CliExecutionMode.AskUser));
            }
            else
            {
                ResumeProcessAndChildren(entry.Prompt.Pid, entry.ChildPids);
            }

            auditItem = BuildAuditItem(
                entry.WorkspaceId,
                entry.AgentId,
                entry.Prompt.AgentName,
                entry.ProjectName ?? ResolveProjectLabel(entry.Prompt.WorkingDirectory),
                entry.Prompt.CommandLine ?? entry.Prompt.ProcessName,
                TelemetryDecision.Allowed,
                isFromAskPrompt: true,
                triggeredRule: "CLI Ask-User Policy (Allowed)");
        }
        else
        {
            var denyMsg = isDismissed
                ? BuildDismissedMessage(entry.Prompt.AgentName)
                : BuildUserDeniedMessage(entry.Prompt.AgentName);

            if (entry.HeldLaunchCompletion is { } tcs)
            {
                tcs.TrySetResult(new CliPreLaunchResponse(
                    Allow: false,
                    Reason: resolvedReason,
                    RequestId: entry.Prompt.RequestId,
                    Mode: CliExecutionMode.AskUser,
                    TerminalErrorMessage: denyMsg));
            }
            else
            {
                ExecuteBlockedTerminationIfAlive(entry.Prompt.Pid, entry.ChildPids, entry.Prompt.ShellPid, entry.Prompt.AgentName, denyMsg, now);
                evicted = true;
            }

            auditItem = BuildAuditItem(
                entry.WorkspaceId,
                entry.AgentId,
                entry.Prompt.AgentName,
                entry.ProjectName ?? ResolveProjectLabel(entry.Prompt.WorkingDirectory),
                entry.Prompt.CommandLine ?? entry.Prompt.ProcessName,
                TelemetryDecision.Blocked,
                isFromAskPrompt: true,
                triggeredRule: isDismissed
                    ? "CLI Ask-User Policy (Notification Dismissed)"
                    : "CLI Ask-User Policy (Blocked by User)");
        }

        if (evicted)
        {
            _discoveryService?.EvictTerminatedAgent(entry.Prompt.Pid);
        }

        await RecordAuditItemsAsync([auditItem], ct).ConfigureAwait(false);

        var resolvedEvent = BuildResolvedEvent(
            entry.Prompt.RequestId,
            entry.Prompt.Pid,
            entry.Prompt.AgentName,
            allowed: effectiveAllow,
            reason: resolvedReason,
            now);

        await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalResolved, resolvedEvent, ct).ConfigureAwait(false);
        await BroadcastAgentDecisionDeltaAsync(entry, effectiveAllow, now, ct).ConfigureAwait(false);

        return new IpcAckResponse(true, effectiveAllow ? "CLI execution resumed." : "CLI execution terminated.");
    }

    public async Task<CliPreLaunchResponse> EvaluatePreLaunchAsync(CliPreLaunchRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (_isShuttingDown)
        {
            return new CliPreLaunchResponse(true, "shutdown", Mode: CliExecutionMode.Allow);
        }

        var mode = CurrentMode;
        if (mode == CliExecutionMode.Allow)
        {
            return new CliPreLaunchResponse(true, "CLI execution policy is Allow.", Mode: CliExecutionMode.Allow);
        }

        var now = DateTimeOffset.UtcNow;
        var targetExe = string.IsNullOrWhiteSpace(request.TargetExecutable) ? request.AgentName : request.TargetExecutable;
        var processName = KernelProcessGraphService.NormalizeProcessName(Path.GetFileNameWithoutExtension(targetExe));
        var agentName = string.IsNullOrWhiteSpace(request.AgentName)
            ? (string.IsNullOrWhiteSpace(processName) ? "CLI Agent" : processName)
            : request.AgentName.Trim();

        string? safeProjectPath = !string.IsNullOrWhiteSpace(request.WorkingDirectory) &&
                                  !ProjectAttributionEngine.IsPoisonedOrNonProjectPath(request.WorkingDirectory)
            ? ProjectAttributionEngine.CanonicalizeDirectory(request.WorkingDirectory)
            : null;
        string? projectName = !string.IsNullOrWhiteSpace(safeProjectPath)
            ? ResolveProjectLabel(safeProjectPath)
            : null;

        if (mode == CliExecutionMode.Block)
        {
            var blockMsg = BuildNewLaunchBlockedMessage(agentName);
            var auditItem = BuildAuditItem(
                workspaceId: null,
                agentId: null,
                agentName: agentName,
                projectName: projectName ?? "System-Wide",
                arguments: request.CommandLine ?? targetExe,
                decision: TelemetryDecision.Blocked,
                isFromAskPrompt: false,
                triggeredRule: "CLI Execution Policy (Block)");
            await RecordAuditItemsAsync([auditItem], ct).ConfigureAwait(false);

            return new CliPreLaunchResponse(
                Allow: false,
                Reason: "policy_block",
                Mode: CliExecutionMode.Block,
                TerminalErrorMessage: blockMsg);
        }

        // AskUser mode: check if ShimPid has an already-approved Agentic CLI ancestor (never a terminal shell).
        ProcessInstanceKey shimKey = request.ShimPid > 4 ? BuildProcessKey(request.ShimPid) : default;
        PendingCliApprovalEntry entry = null!;
        Task<CliPreLaunchResponse>? existingHeldTask = null;

        lock (_sync)
        {
            if (request.ShellPid is > 4)
            {
                TryRecordKnownShellLocked(request.ShellPid.Value);
            }

            if (shimKey.Pid > 4 && IsProcessOrAncestorApprovedLocked(shimKey.Pid, shimKey))
            {
                return new CliPreLaunchResponse(true, "Inherited approved Agentic CLI ancestor.", Mode: CliExecutionMode.AskUser);
            }

            var shellKey = BuildShellAgentKey(request.ShellPid, agentName, processName);
            if (shellKey is { } sk && _pendingByShellAgent.TryGetValue(sk, out var existingShellPending))
            {
                var existingTcs = existingShellPending.HeldLaunchCompletion ??=
                    new TaskCompletionSource<CliPreLaunchResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
                existingHeldTask = existingTcs.Task;
            }
            else
            {
                var prompt = new CliApprovalPromptDto(
                    RequestId: $"cliguard-{Guid.NewGuid():N}"[..20],
                    Pid: request.ShimPid,
                    AgentName: agentName,
                    ProcessName: string.IsNullOrWhiteSpace(processName) ? agentName : processName,
                    WorkingDirectory: safeProjectPath,
                    TerminalHost: request.TerminalHost,
                    ShellProcess: request.ShellProcess,
                    ShellPid: request.ShellPid,
                    CommandLine: request.CommandLine,
                    RequestedUtc: now,
                    ProjectName: projectName,
                    ProjectPath: safeProjectPath,
                    IsAlreadyRunning: false,
                    TimeoutSeconds: TimeoutSeconds);

                var tcs = new TaskCompletionSource<CliPreLaunchResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
                entry = new PendingCliApprovalEntry
                {
                    Prompt = prompt,
                    ProcessKey = shimKey,
                    ChildPids = Array.Empty<int>(),
                    ProjectName = projectName ?? ResolveProjectLabel(safeProjectPath),
                    ShellAgentKey = shellKey,
                    HeldLaunchCompletion = tcs,
                    IsHeldLaunch = true
                };

                RegisterPendingLocked(entry);
            }
        }

        if (existingHeldTask is not null)
        {
            return await existingHeldTask.ConfigureAwait(false);
        }

        if (_isShuttingDown)
        {
            return new CliPreLaunchResponse(true, "shutdown", Mode: CliExecutionMode.Allow);
        }

        StartPendingTimeoutWatcher(entry);
        await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalRequested, entry.Prompt, CancellationToken.None).ConfigureAwait(false);

        using var cancelReg = ct.Register(() => _ = CancelPendingByDisconnectOrCtrlCAsync(entry.Prompt.RequestId));
        return await entry.HeldLaunchCompletion!.Task.ConfigureAwait(false);
    }

    public async Task EvaluateDiscoveredAgentsAsync(IReadOnlyList<DetectedAgentDto> currentAgents, CancellationToken ct = default)
    {
        if (currentAgents is null || _isShuttingDown)
        {
            return;
        }

        var mode = CurrentMode;
        if (mode == CliExecutionMode.Allow &&
            _pendingByRequestId.Count == 0 &&
            _allowedKeys.Count == 0 &&
            _blockedKeys.Count == 0 &&
            _cliRootKeys.Count == 0 &&
            _knownShellInstances.Count == 0)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var toBlockAndKill = new List<(DetectedAgentDto Agent, string Message)>();
        var toPromptAndSuspend = new List<(PendingCliApprovalEntry Entry, IReadOnlyList<int> ChildPids)>();
        var expiredResolved = new List<CliApprovalResolvedEvent>();
        var auditItems = new List<GuardAuditItem>();

        var livePids = new HashSet<int>(currentAgents.Select(a => a.Pid));
        foreach (var a in currentAgents)
        {
            if (a.ChildPids is not null)
            {
                foreach (var c in a.ChildPids) livePids.Add(c);
            }
        }

        lock (_sync)
        {
            RecordKnownShellPidsLocked(currentAgents);

            // Clean up pending prompts whose process vanished externally.
            foreach (var pending in _pendingByRequestId.Values.ToList())
            {
                if (!livePids.Contains(pending.Prompt.Pid) &&
                    _processController.GetProcessCreateTimeUtc(pending.Prompt.Pid) is null)
                {
                    if (Interlocked.Exchange(ref pending.DecisionClaimed, 1) != 0)
                    {
                        continue;
                    }

                    RemovePendingLocked(pending);
                    pending.HeldLaunchCompletion?.TrySetResult(new CliPreLaunchResponse(
                        Allow: false,
                        Reason: "cancelled",
                        RequestId: pending.Prompt.RequestId,
                        Mode: mode));
                    expiredResolved.Add(BuildResolvedEvent(
                        pending.Prompt.RequestId,
                        pending.Prompt.Pid,
                        pending.Prompt.AgentName,
                        allowed: false,
                        reason: "cancelled",
                        now));
                }
            }

            if (mode == CliExecutionMode.Allow)
            {
                PruneTransientCooldowns(now);
                goto AfterEval;
            }

            var batchChildPids = CollectAllNonMcpChildPids(currentAgents);

            foreach (var agent in currentAgents)
            {
                if (!IsTargetCliAgent(agent))
                {
                    continue;
                }

                // Never evaluate already-exited / tombstoned processes or PIDs within the termination cooldown.
                var liveCreateTime = _processController.GetProcessCreateTimeUtc(agent.Pid);
                if (liveCreateTime is null)
                {
                    continue;
                }

                var key = new ProcessInstanceKey(agent.Pid, liveCreateTime.Value);
                _cliRootKeys.Add(key);

                var nonMcpChildren = GetNonMcpChildPids(agent);

                if (mode == CliExecutionMode.Block)
                {
                    if (_pendingByProcessKey.TryGetValue(key, out var existingPending) &&
                        Interlocked.Exchange(ref existingPending.DecisionClaimed, 1) == 0)
                    {
                        RemovePendingLocked(existingPending);
                        existingPending.HeldLaunchCompletion?.TrySetResult(new CliPreLaunchResponse(
                            Allow: false,
                            Reason: "policy_block",
                            RequestId: existingPending.Prompt.RequestId,
                            Mode: CliExecutionMode.Block,
                            TerminalErrorMessage: BuildNewLaunchBlockedMessage(existingPending.Prompt.AgentName)));
                        expiredResolved.Add(BuildResolvedEvent(
                            existingPending.Prompt.RequestId,
                            existingPending.Prompt.Pid,
                            existingPending.Prompt.AgentName,
                            allowed: false,
                            reason: "policy_block",
                            now));
                    }

                    if (IsInstanceOrTreeAlreadyHandledLocked(agent.Pid, liveCreateTime.Value.UtcTicks, nonMcpChildren, now))
                    {
                        continue;
                    }

                    // Mark root + non-MCP runtime children handled BEFORE calling WriteTerminalErrorAndTerminate.
                    MarkBlockedTreeHandledLocked(agent.Pid, liveCreateTime.Value.UtcTicks, nonMcpChildren, now);

                    toBlockAndKill.Add((agent, BuildNewLaunchBlockedMessage(agent.Name)));
                    auditItems.Add(BuildAuditItem(
                        agent.MatchedWorkspaceId,
                        agent.MatchedAgentId ?? agent.Id,
                        agent.Name,
                        agent.MatchedWorkspaceName ?? ResolveProjectLabel(agent.WorkingDirectory),
                        agent.CommandLine ?? agent.ProcessName,
                        TelemetryDecision.Blocked,
                        isFromAskPrompt: false,
                        triggeredRule: "CLI Execution Policy (Block)"));
                }
                else if (mode == CliExecutionMode.AskUser)
                {
                    if (_blockedKeys.ContainsKey(key) || HasBlockedAncestorLocked(agent.Pid))
                    {
                        if (!IsInstanceOrTreeAlreadyHandledLocked(agent.Pid, liveCreateTime.Value.UtcTicks, nonMcpChildren, now))
                        {
                            MarkBlockedTreeHandledLocked(agent.Pid, liveCreateTime.Value.UtcTicks, nonMcpChildren, now);
                            toBlockAndKill.Add((agent, BuildUserDeniedMessage(agent.Name)));
                        }
                        continue;
                    }

                    if (IsProcessOrAncestorApprovedLocked(agent.Pid, key))
                    {
                        // Also ensure non-MCP runtime child PIDs inherit approval key.
                        _cliRootKeys.Add(BuildProcessKey(agent.Pid));
                        RegisterAllowedProcessTreeLocked(agent.Pid, nonMcpChildren);
                        continue;
                    }

                    if (batchChildPids.Contains(agent.Pid) ||
                        IsAlreadyPendingLocked(agent.Pid, key, agent.ShellPid, agent.Name, agent.ProcessName))
                    {
                        continue;
                    }

                    var childPids = nonMcpChildren;
                    var entry = BuildPendingEntryFromAgent(agent, key, childPids, now, isAlreadyRunning: false);

                    RegisterPendingLocked(entry);
                    toPromptAndSuspend.Add((entry, childPids));
                }
            }

            PruneTransientCooldowns(now);

        AfterEval:;
        }

        // Suspend, arm 30s timeout watcher, and notify newly detected AskUser targets outside lock.
        foreach (var (entry, childPids) in toPromptAndSuspend)
        {
            if (_isShuttingDown)
            {
                break;
            }

            SuspendProcessAndChildren(entry.Prompt.Pid, childPids);
            StartPendingTimeoutWatcher(entry);
            await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalRequested, entry.Prompt, ct).ConfigureAwait(false);
        }

        foreach (var (agent, message) in toBlockAndKill)
        {
            ExecuteBlockedTermination(agent.Pid, GetNonMcpChildPids(agent), agent.ShellPid, agent.Name, message, now);
            _discoveryService?.EvictTerminatedAgent(agent.Pid);
        }

        await RecordAuditItemsAsync(auditItems, ct).ConfigureAwait(false);
        await BroadcastResolvedEventsAsync(expiredResolved, ct).ConfigureAwait(false);
    }

    private bool IsTargetCliAgent(DetectedAgentDto agent)
    {
        if (agent.Pid <= 4 || agent.IsMcpServer)
        {
            return false;
        }

        if (!string.Equals(agent.AgentArchetype, ArchetypeCli, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var cleanProcName = KernelProcessGraphService.NormalizeProcessName(agent.ProcessName);
        if (TerminalShellNames.Contains(cleanProcName))
        {
            return false;
        }

        if (string.Equals(cleanProcName, "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase) ||
            AgentDiscoveryService.IsMcpServerInvocation(agent.CommandLine, agent.ProcessName))
        {
            return false;
        }

        return !_processController.IsProtectedProcess(agent.Pid, agent.ProcessName);
    }

    private PendingCliApprovalEntry BuildPendingEntryFromAgent(
        DetectedAgentDto agent,
        ProcessInstanceKey key,
        IReadOnlyList<int> childPids,
        DateTimeOffset now,
        bool isAlreadyRunning)
    {
        string? rawProjectPath = !string.IsNullOrWhiteSpace(agent.ProjectPath)
            ? agent.ProjectPath
            : agent.WorkingDirectory;
        string? safeProjectPath = !string.IsNullOrWhiteSpace(rawProjectPath) &&
                                  !ProjectAttributionEngine.IsPoisonedOrNonProjectPath(rawProjectPath)
            ? ProjectAttributionEngine.CanonicalizeDirectory(rawProjectPath)
            : null;
        string? safeProjectName = !string.IsNullOrWhiteSpace(agent.ProjectName) &&
                                  !string.Equals(agent.ProjectName, "No workspace", StringComparison.OrdinalIgnoreCase)
            ? agent.ProjectName
            : !string.IsNullOrWhiteSpace(agent.MatchedWorkspaceName)
                ? agent.MatchedWorkspaceName
                : !string.IsNullOrWhiteSpace(safeProjectPath)
                    ? ResolveProjectLabel(safeProjectPath)
                    : null;

        var prompt = new CliApprovalPromptDto(
            RequestId: $"cliguard-{Guid.NewGuid():N}"[..20],
            Pid: agent.Pid,
            AgentName: agent.Name,
            ProcessName: agent.ProcessName,
            WorkingDirectory: safeProjectPath,
            TerminalHost: agent.TerminalHost,
            ShellProcess: agent.ShellProcess,
            ShellPid: agent.ShellPid,
            CommandLine: agent.CommandLine,
            RequestedUtc: now,
            ProjectName: safeProjectName,
            ProjectPath: safeProjectPath,
            IsAlreadyRunning: isAlreadyRunning,
            TimeoutSeconds: TimeoutSeconds);

        return new PendingCliApprovalEntry
        {
            Prompt = prompt,
            ProcessKey = key,
            ChildPids = childPids,
            WorkspaceId = agent.MatchedWorkspaceId,
            AgentId = agent.MatchedAgentId ?? agent.Id,
            ProjectName = safeProjectName ?? ResolveProjectLabel(safeProjectPath),
            ShellAgentKey = BuildShellAgentKey(agent.ShellPid, agent.Name, agent.ProcessName),
            SourceAgent = agent
        };
    }

    private static bool ResolveEffectiveAllow(CliApprovalDecisionRequest request)
    {
        if (!string.IsNullOrWhiteSpace(request.Decision))
        {
            var normalized = request.Decision.Trim();
            if (normalized.Equals("block", StringComparison.OrdinalIgnoreCase) ||
                normalized.Equals("block_cli", StringComparison.OrdinalIgnoreCase) ||
                normalized.Equals("no", StringComparison.OrdinalIgnoreCase) ||
                normalized.Equals("deny", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (normalized.Equals("allow", StringComparison.OrdinalIgnoreCase) ||
                normalized.Equals("allow_cli", StringComparison.OrdinalIgnoreCase) ||
                normalized.Equals("yes", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return request.Allow;
    }

    private static (int ShellPid, string AgentFamily)? BuildShellAgentKey(
        int? shellPid,
        string? agentName,
        string? processName)
    {
        if (shellPid is not > 4)
        {
            return null;
        }

        string family = NormalizeAgentFamily(agentName, processName);
        return string.IsNullOrEmpty(family) ? null : (shellPid.Value, family);
    }

    private static string NormalizeAgentFamily(string? agentName, string? processName)
    {
        var candidate = !string.IsNullOrWhiteSpace(agentName) ? agentName.Trim() : (processName ?? string.Empty).Trim();
        var lower = candidate.ToLowerInvariant();
        if (lower.EndsWith(".exe", StringComparison.Ordinal))
        {
            lower = lower[..^4];
        }

        return lower switch
        {
            "claude" or "claude code" => "claude code",
            "gemini" or "gemini cli" => "gemini cli",
            "codex" or "codex cli" => "codex cli",
            "agy" or "antigravity cli" => "antigravity cli",
            "copilot" or "gh" or "github copilot cli" => "github copilot cli",
            "aider" or "aider cli" => "aider cli",
            "opencode" or "opencode cli" => "opencode cli",
            "hermes" or "hermes agent" => "hermes agent",
            "goose" or "goose agent" => "goose agent",
            _ => lower
        };
    }

    private static HashSet<int> CollectAllNonMcpChildPids(IReadOnlyList<DetectedAgentDto> agents)
    {
        var childSet = new HashSet<int>();
        foreach (var a in agents)
        {
            foreach (int cp in GetNonMcpChildPids(a))
            {
                if (cp > 4)
                {
                    childSet.Add(cp);
                }
            }
        }
        return childSet;
    }

    private void RegisterPendingLocked(PendingCliApprovalEntry entry)
    {
        _pendingByRequestId[entry.Prompt.RequestId] = entry;
        if (entry.ProcessKey.Pid > 4)
        {
            _pendingByProcessKey[entry.ProcessKey] = entry;
        }

        if (entry.ShellAgentKey is { } sk)
        {
            _pendingByShellAgent[sk] = entry;
        }

        foreach (int cp in entry.ChildPids)
        {
            if (cp > 4)
            {
                _pendingChildPids[cp] = entry;
            }
        }
    }

    private bool IsAlreadyPendingLocked(
        int pid,
        ProcessInstanceKey key,
        int? shellPid,
        string? agentName,
        string? processName)
    {
        if (_pendingByProcessKey.ContainsKey(key) ||
            _pendingChildPids.ContainsKey(pid) ||
            HasPendingAncestorLocked(pid))
        {
            return true;
        }

        var sk = BuildShellAgentKey(shellPid, agentName, processName);
        if (sk is not null && _pendingByShellAgent.ContainsKey(sk.Value))
        {
            return true;
        }

        return false;
    }

    private static CliApprovalResolvedEvent BuildResolvedEvent(
        string requestId,
        int pid,
        string agentName,
        bool allowed,
        string reason,
        DateTimeOffset resolvedUtc) =>
        new(
            RequestId: requestId,
            Pid: pid,
            AgentName: agentName,
            Allowed: allowed,
            Reason: reason,
            ResolvedUtc: resolvedUtc,
            Decision: allowed ? "Allow" : "Block",
            ResolvedAtUtc: resolvedUtc);

    private async Task BroadcastAgentDecisionDeltaAsync(
        PendingCliApprovalEntry entry,
        bool allowed,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (_broadcaster is null)
        {
            return;
        }

        if (!allowed)
        {
            string agentId = entry.AgentId ?? entry.SourceAgent?.Id ?? $"detected-{entry.Prompt.Pid}-{entry.Prompt.ProcessName}";
            await BroadcastSafeAsync(
                IpcMessageTypes.AgentExited,
                new AgentExitedEvent(entry.Prompt.Pid, agentId, now),
                ct).ConfigureAwait(false);
            return;
        }

        var updatedDto = _discoveryService?
            .GetCachedSnapshot()
            .Agents
            .FirstOrDefault(a => a.Pid == entry.Prompt.Pid);

        updatedDto ??= entry.SourceAgent ?? new DetectedAgentDto(
            Id: entry.AgentId ?? $"detected-{entry.Prompt.Pid}-{entry.Prompt.ProcessName}",
            Name: entry.Prompt.AgentName,
            ProcessName: entry.Prompt.ProcessName,
            Pid: entry.Prompt.Pid,
            RuntimeKind: AgentRuntimeKind.Cloud,
            CloudProvider: null,
            LocalRuntime: null,
            RemoteEndpoints: Array.Empty<string>(),
            LocalPorts: Array.Empty<int>(),
            WorkingDirectory: entry.Prompt.WorkingDirectory,
            CommandLine: entry.Prompt.CommandLine,
            IsGuarded: !string.IsNullOrWhiteSpace(entry.WorkspaceId),
            GuardedProxyId: null,
            MatchedWorkspaceId: entry.WorkspaceId,
            MatchedWorkspaceName: entry.ProjectName,
            MatchedAgentId: entry.AgentId,
            DetectedMarkers: Array.Empty<string>(),
            DetectedUtc: entry.Prompt.RequestedUtc,
            SourceType: AgentSourceType.CLI,
            AgentArchetype: ArchetypeCli,
            TerminalHost: entry.Prompt.TerminalHost,
            ShellProcess: entry.Prompt.ShellProcess,
            ShellPid: entry.Prompt.ShellPid,
            ProjectName: entry.ProjectName,
            ProjectPath: entry.Prompt.ProjectPath);

        await BroadcastSafeAsync(
            IpcMessageTypes.AgentUpdated,
            new DetectedAgentDeltaEvent(updatedDto),
            ct).ConfigureAwait(false);
    }

    private void RecordKnownShellPidsLocked(IReadOnlyList<DetectedAgentDto> agents)
    {
        foreach (var a in agents)
        {
            if (a.ShellPid is > 4)
            {
                TryRecordKnownShellLocked(a.ShellPid.Value);
            }
        }
    }

    private void TryRecordKnownShellLocked(int shellPid)
    {
        if (shellPid <= 4)
        {
            return;
        }

        var createTime = _processController.GetProcessCreateTimeUtc(shellPid);
        if (createTime is { } ct && ct != DateTimeOffset.MinValue)
        {
            _knownShellInstances.Add((shellPid, ct.UtcTicks));
        }
    }

    private bool IsKnownLiveShellLocked(int pid, Dictionary<int, long?>? probeCache = null)
    {
        if (pid <= 4 || _knownShellInstances.Count == 0)
        {
            return false;
        }

        if (probeCache is not null && probeCache.TryGetValue(pid, out long? cachedTicks))
        {
            return cachedTicks.HasValue && _knownShellInstances.Contains((pid, cachedTicks.Value));
        }

        var live = _processController.GetProcessCreateTimeUtc(pid);
        long? liveTicks = live is { } ct && ct != DateTimeOffset.MinValue ? ct.UtcTicks : null;
        if (probeCache is not null)
        {
            probeCache[pid] = liveTicks;
        }

        return liveTicks.HasValue && _knownShellInstances.Contains((pid, liveTicks.Value));
    }

    private void StartPendingTimeoutWatcher(PendingCliApprovalEntry entry)
    {
        var requestId = entry.Prompt.RequestId;
        var token = entry.TimeoutCts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(_approvalTimeout, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            await ExpirePendingRequestAsync(requestId).ConfigureAwait(false);
        });
    }

    private async Task ExpirePendingRequestAsync(string requestId)
    {
        if (_isShuttingDown)
        {
            return;
        }

        PendingCliApprovalEntry? entry;
        var now = DateTimeOffset.UtcNow;

        lock (_sync)
        {
            if (_isShuttingDown ||
                !_pendingByRequestId.TryGetValue(requestId, out entry) ||
                Interlocked.Exchange(ref entry.DecisionClaimed, 1) != 0)
            {
                return;
            }

            RemovePendingLocked(entry);
            if (!entry.IsHeldLaunch)
            {
                long? createTicks = entry.ProcessKey.CreateTimeUtc != DateTimeOffset.MinValue
                    ? entry.ProcessKey.CreateTimeUtc.UtcTicks
                    : _processController.GetProcessCreateTimeUtc(entry.Prompt.Pid)?.UtcTicks;
                MarkBlockedTreeHandledLocked(entry.Prompt.Pid, createTicks, entry.ChildPids, now);
            }
        }

        string timeoutMessage = BuildTimeoutMessage(entry.Prompt.AgentName, entry.Prompt.IsAlreadyRunning);
        if (entry.HeldLaunchCompletion is { } tcs)
        {
            tcs.TrySetResult(new CliPreLaunchResponse(
                Allow: false,
                Reason: "timeout",
                RequestId: entry.Prompt.RequestId,
                Mode: CliExecutionMode.AskUser,
                TimedOut: true,
                TerminalErrorMessage: timeoutMessage));
        }
        else
        {
            ExecuteBlockedTerminationIfAlive(entry.Prompt.Pid, entry.ChildPids, entry.Prompt.ShellPid, entry.Prompt.AgentName, timeoutMessage, now);
            _discoveryService?.EvictTerminatedAgent(entry.Prompt.Pid);
        }

        var auditItem = BuildAuditItem(
            entry.WorkspaceId,
            entry.AgentId,
            entry.Prompt.AgentName,
            entry.ProjectName ?? ResolveProjectLabel(entry.Prompt.WorkingDirectory),
            entry.Prompt.CommandLine ?? entry.Prompt.ProcessName,
            TelemetryDecision.Blocked,
            isFromAskPrompt: true,
            triggeredRule: entry.Prompt.IsAlreadyRunning
                ? "CLI Keep-Running Policy (Timeout)"
                : "CLI Ask-User Policy (Timeout)");

        await RecordAuditItemsAsync([auditItem], CancellationToken.None).ConfigureAwait(false);

        var resolvedEvent = BuildResolvedEvent(
            entry.Prompt.RequestId,
            entry.Prompt.Pid,
            entry.Prompt.AgentName,
            allowed: false,
            reason: "timeout",
            now);

        await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalResolved, resolvedEvent, CancellationToken.None).ConfigureAwait(false);
        await BroadcastAgentDecisionDeltaAsync(entry, allowed: false, now, CancellationToken.None).ConfigureAwait(false);
    }

    private async Task CancelPendingByDisconnectOrCtrlCAsync(string requestId)
    {
        PendingCliApprovalEntry? entry;
        var now = DateTimeOffset.UtcNow;

        lock (_sync)
        {
            if (!_pendingByRequestId.TryGetValue(requestId, out entry) ||
                Interlocked.Exchange(ref entry.DecisionClaimed, 1) != 0)
            {
                return;
            }

            RemovePendingLocked(entry);
        }

        string cancelMsg = BuildCancelledMessage(entry.Prompt.AgentName);
        if (entry.HeldLaunchCompletion is { } tcs)
        {
            tcs.TrySetResult(new CliPreLaunchResponse(
                Allow: false,
                Reason: "cancelled",
                RequestId: entry.Prompt.RequestId,
                Mode: CliExecutionMode.AskUser,
                TerminalErrorMessage: cancelMsg));
        }

        // Print only if process or shell is still alive; skip silently when terminal already exited.
        if (entry.Prompt.Pid > 4 &&
            _processController.GetProcessCreateTimeUtc(entry.Prompt.Pid) is not null &&
            !_processController.IsProtectedProcess(entry.Prompt.Pid))
        {
            _processController.WriteTerminalErrorAndTerminate(
                entry.Prompt.Pid,
                entry.ChildPids,
                entry.Prompt.ShellPid,
                cancelMsg,
                terminateAfterWrite: false);
        }

        var resolvedEvent = BuildResolvedEvent(
            entry.Prompt.RequestId,
            entry.Prompt.Pid,
            entry.Prompt.AgentName,
            allowed: false,
            reason: "cancelled",
            now);

        await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalResolved, resolvedEvent, CancellationToken.None).ConfigureAwait(false);
        await BroadcastAgentDecisionDeltaAsync(entry, allowed: false, now, CancellationToken.None).ConfigureAwait(false);
    }

    private void ExecuteBlockedTerminationIfAlive(
        int targetPid,
        IReadOnlyList<int>? childPids,
        int? fallbackShellPid,
        string agentName,
        string message,
        DateTimeOffset now)
    {
        bool targetAlive = targetPid > 4 && _processController.GetProcessCreateTimeUtc(targetPid) is not null;
        bool shellAlive = fallbackShellPid is > 4 && _processController.GetProcessCreateTimeUtc(fallbackShellPid.Value) is not null;
        if (!targetAlive && !shellAlive)
        {
            return;
        }

        ExecuteBlockedTermination(targetPid, childPids, fallbackShellPid, agentName, message, now);
    }

    private static IReadOnlyList<int> GetNonMcpChildPids(DetectedAgentDto agent)
    {
        var children = agent.ChildPids;
        if (children is null || children.Count == 0)
        {
            return Array.Empty<int>();
        }

        if (agent.McpChildPids is null || agent.McpChildPids.Count == 0)
        {
            return children;
        }

        var mcpSet = agent.McpChildPids.ToHashSet();
        var filtered = new List<int>(children.Count);
        foreach (int childPid in children)
        {
            if (!mcpSet.Contains(childPid))
            {
                filtered.Add(childPid);
            }
        }
        return filtered;
    }

    private ProcessInstanceKey BuildProcessKey(int pid)
    {
        var createTime = _processController.GetProcessCreateTimeUtc(pid) ?? DateTimeOffset.MinValue;
        return new ProcessInstanceKey(pid, createTime);
    }

    private void RegisterAllowedProcessTreeLocked(int rootPid, IReadOnlyList<int>? childPids)
    {
        if (rootPid > 4 && !IsKnownLiveShellLocked(rootPid) && !_processController.IsProtectedProcess(rootPid))
        {
            _allowedKeys[BuildProcessKey(rootPid)] = 1;
        }

        if (childPids is null)
        {
            return;
        }

        foreach (int childPid in childPids)
        {
            if (childPid > 4 && !IsKnownLiveShellLocked(childPid) && !_processController.IsProtectedProcess(childPid))
            {
                _allowedKeys[BuildProcessKey(childPid)] = 1;
            }
        }
    }

    private bool IsInstanceOrTreeAlreadyHandledLocked(
        int pid,
        long createTimeTicks,
        IReadOnlyList<int>? childPids,
        DateTimeOffset now)
    {
        if (_handledBlockedInstances.ContainsKey((pid, createTimeTicks)))
        {
            return true;
        }

        if (_recentTerminatedPids.TryGetValue(pid, out var terminatedAt) &&
            (now - terminatedAt) < TerminatedPidCooldown)
        {
            return true;
        }

        if (HasBlockedAncestorLocked(pid))
        {
            return true;
        }

        return false;
    }

    private void MarkBlockedTreeHandledLocked(
        int rootPid,
        long? rootCreateTimeTicks,
        IReadOnlyList<int>? childPids,
        DateTimeOffset now)
    {
        if (rootPid > 4)
        {
            _recentTerminatedPids[rootPid] = now;
            if (rootCreateTimeTicks.HasValue)
            {
                _handledBlockedInstances[(rootPid, rootCreateTimeTicks.Value)] = now;
                _blockedKeys[new ProcessInstanceKey(rootPid, new DateTimeOffset(rootCreateTimeTicks.Value, TimeSpan.Zero))] = 1;
            }
        }

        if (childPids is null)
        {
            return;
        }

        foreach (int childPid in childPids)
        {
            if (childPid <= 4 || _processController.IsProtectedProcess(childPid))
            {
                continue;
            }

            _recentTerminatedPids[childPid] = now;
            var childCreateTime = _processController.GetProcessCreateTimeUtc(childPid);
            if (childCreateTime.HasValue)
            {
                _handledBlockedInstances[(childPid, childCreateTime.Value.UtcTicks)] = now;
                _blockedKeys[new ProcessInstanceKey(childPid, childCreateTime.Value)] = 1;
            }
        }
    }

    private void ExecuteBlockedTermination(
        int targetPid,
        IReadOnlyList<int>? childPids,
        int? fallbackShellPid,
        string agentName,
        string message,
        DateTimeOffset now)
    {
        var cooldownKey = (fallbackShellPid, agentName ?? string.Empty);
        bool shouldWriteConsole = true;

        if (_consoleNotifyCooldowns.TryGetValue(cooldownKey, out var lastPrinted) &&
            (now - lastPrinted) < ConsoleCooldown)
        {
            shouldWriteConsole = false;
        }
        else
        {
            _consoleNotifyCooldowns[cooldownKey] = now;
        }

        if (shouldWriteConsole)
        {
            _processController.WriteTerminalErrorAndTerminate(targetPid, childPids, fallbackShellPid, message, terminateAfterWrite: true);
        }
        else
        {
            if (childPids is not null)
            {
                foreach (int childPid in childPids)
                {
                    if (childPid > 4 && childPid != fallbackShellPid && !_processController.IsProtectedProcess(childPid))
                    {
                        _processController.TerminateProcessTree(childPid, fallbackShellPid);
                    }
                }
            }
            _processController.TerminateProcessTree(targetPid, fallbackShellPid);
        }
    }

    private void PruneTransientCooldowns(DateTimeOffset now)
    {
        foreach (var kvp in _recentTerminatedPids)
        {
            if ((now - kvp.Value) > TimeSpan.FromSeconds(10))
            {
                _recentTerminatedPids.TryRemove(kvp.Key, out _);
            }
        }

        foreach (var kvp in _consoleNotifyCooldowns)
        {
            if ((now - kvp.Value) > TimeSpan.FromSeconds(10))
            {
                _consoleNotifyCooldowns.TryRemove(kvp.Key, out _);
            }
        }

        if (_handledBlockedInstances.Count > 1000)
        {
            foreach (var kvp in _handledBlockedInstances)
            {
                if ((now - kvp.Value) > TimeSpan.FromMinutes(30))
                {
                    _handledBlockedInstances.TryRemove(kvp.Key, out _);
                }
            }
        }

        PruneExitedProcessKeysLocked();
    }

    internal (int AllowedKeys, int BlockedKeys, int CliRootKeys, int KnownShellInstances) GetTrackedProcessCountsForTesting()
    {
        lock (_sync)
        {
            return (_allowedKeys.Count, _blockedKeys.Count, _cliRootKeys.Count, _knownShellInstances.Count);
        }
    }

    private void PruneExitedProcessKeysLocked()
    {
        if (_allowedKeys.Count == 0 &&
            _blockedKeys.Count == 0 &&
            _cliRootKeys.Count == 0 &&
            _knownShellInstances.Count == 0)
        {
            return;
        }

        var probeCache = new Dictionary<int, long?>();

        if (_allowedKeys.Count > 0)
        {
            foreach (var key in _allowedKeys.Keys.ToArray())
            {
                if (!_pendingByProcessKey.ContainsKey(key) &&
                    !IsSameProcessInstanceAliveLocked(key.Pid, key.CreateTimeUtc.UtcTicks, probeCache))
                {
                    _allowedKeys.Remove(key);
                }
            }
        }

        if (_blockedKeys.Count > 0)
        {
            foreach (var key in _blockedKeys.Keys.ToArray())
            {
                if (!IsSameProcessInstanceAliveLocked(key.Pid, key.CreateTimeUtc.UtcTicks, probeCache))
                {
                    _blockedKeys.Remove(key);
                }
            }
        }

        if (_cliRootKeys.Count > 0)
        {
            foreach (var key in _cliRootKeys.ToArray())
            {
                if (!_pendingByProcessKey.ContainsKey(key) &&
                    !IsSameProcessInstanceAliveLocked(key.Pid, key.CreateTimeUtc.UtcTicks, probeCache))
                {
                    _cliRootKeys.Remove(key);
                }
            }
        }

        if (_knownShellInstances.Count > 0)
        {
            foreach (var shellKey in _knownShellInstances.ToArray())
            {
                if (!IsSameProcessInstanceAliveLocked(shellKey.Pid, shellKey.CreateTimeTicks, probeCache))
                {
                    _knownShellInstances.Remove(shellKey);
                }
            }
        }
    }

    private bool IsSameProcessInstanceAliveLocked(int pid, long expectedCreateTimeTicks, Dictionary<int, long?> probeCache)
    {
        if (pid <= 4 || expectedCreateTimeTicks <= 0)
        {
            return false;
        }

        if (!probeCache.TryGetValue(pid, out long? liveTicks))
        {
            var live = _processController.GetProcessCreateTimeUtc(pid);
            liveTicks = live is { } ct && ct != DateTimeOffset.MinValue ? ct.UtcTicks : null;
            probeCache[pid] = liveTicks;
        }

        return liveTicks.HasValue && liveTicks.Value == expectedCreateTimeTicks;
    }

    private void RemovePendingLocked(PendingCliApprovalEntry entry)
    {
        _pendingByRequestId.Remove(entry.Prompt.RequestId);
        if (entry.ProcessKey.Pid > 4)
        {
            _pendingByProcessKey.Remove(entry.ProcessKey);
        }

        if (entry.ShellAgentKey is { } sk &&
            _pendingByShellAgent.TryGetValue(sk, out var mapped) &&
            ReferenceEquals(mapped, entry))
        {
            _pendingByShellAgent.Remove(sk);
        }

        foreach (int cp in entry.ChildPids)
        {
            if (_pendingChildPids.TryGetValue(cp, out var childMapped) && ReferenceEquals(childMapped, entry))
            {
                _pendingChildPids.Remove(cp);
            }
        }

        try { entry.TimeoutCts.Cancel(); } catch { }
        try { entry.TimeoutCts.Dispose(); } catch { }
    }

    private bool IsProcessOrAncestorApprovedLocked(int pid, ProcessInstanceKey selfKey)
    {
        if (_allowedKeys.ContainsKey(selfKey))
        {
            return true;
        }

        foreach (var ancKey in WalkNonProtectedAncestors(pid))
        {
            if (_cliRootKeys.Contains(ancKey) && _allowedKeys.ContainsKey(ancKey))
            {
                _allowedKeys[selfKey] = 1;
                return true;
            }
        }

        return false;
    }

    private bool HasPendingAncestorLocked(int pid)
    {
        foreach (var ancKey in WalkNonProtectedAncestors(pid))
        {
            if (_cliRootKeys.Contains(ancKey) && _pendingByProcessKey.ContainsKey(ancKey))
            {
                return true;
            }
        }

        return false;
    }

    private bool HasBlockedAncestorLocked(int pid)
    {
        foreach (var ancKey in WalkNonProtectedAncestors(pid))
        {
            if (_cliRootKeys.Contains(ancKey) && _blockedKeys.ContainsKey(ancKey))
            {
                return true;
            }
        }

        return false;
    }

    private List<ProcessInstanceKey> WalkNonProtectedAncestors(int pid)
    {
        var results = new List<ProcessInstanceKey>();
        var visited = new HashSet<int> { pid };
        int? current = pid;

        for (int depth = 0; depth < MaxAncestorWalkDepth && current.HasValue; depth++)
        {
            int? parentPid = _processController.GetParentPid(current.Value);
            if (!parentPid.HasValue || parentPid.Value <= 4 || !visited.Add(parentPid.Value))
            {
                break;
            }

            // Stop immediately at interactive shells/hosts or AegisX itself so sibling CLIs
            // spawned in the same PowerShell/CMD window never inherit another CLI's approval.
            if (IsKnownLiveShellLocked(parentPid.Value) || _processController.IsProtectedProcess(parentPid.Value))
            {
                break;
            }

            results.Add(BuildProcessKey(parentPid.Value));
            current = parentPid.Value;
        }

        return results;
    }

    private void SuspendProcessAndChildren(int pid, IReadOnlyList<int> childPids)
    {
        foreach (int childPid in childPids)
        {
            _processController.SuspendProcess(childPid);
        }

        _processController.SuspendProcess(pid);
    }

    private void ResumeProcessAndChildren(int pid, IReadOnlyList<int> childPids)
    {
        _processController.ResumeProcess(pid);
        foreach (int childPid in childPids)
        {
            _processController.ResumeProcess(childPid);
        }
    }

    private async Task PersistModeAsync(CliExecutionMode mode, DateTimeOffset updatedUtc, CancellationToken ct)
    {
        if (_connectionFactory is null)
        {
            return;
        }

        try
        {
            using var conn = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await EnsureSettingsTableAsync(conn, ct).ConfigureAwait(false);

            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO daemon_settings (key, value, updated_utc)
                VALUES ($key, $value, $updatedUtc)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_utc = excluded.updated_utc;
                """;
            cmd.Parameters.AddWithValue("$key", SettingKey);
            cmd.Parameters.AddWithValue("$value", mode.ToString());
            cmd.Parameters.AddWithValue("$updatedUtc", updatedUtc.ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed persisting CLI execution mode '{Mode}' to SQLite.", mode);
        }
    }

    private static async Task EnsureSettingsTableAsync(Microsoft.Data.Sqlite.SqliteConnection conn, CancellationToken ct)
    {
        using var ddl = conn.CreateCommand();
        ddl.CommandText = """
            CREATE TABLE IF NOT EXISTS daemon_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );
            """;
        await ddl.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private async Task RecordAuditItemsAsync(IReadOnlyList<GuardAuditItem> items, CancellationToken ct)
    {
        if (items.Count == 0)
        {
            return;
        }

        foreach (var item in items)
        {
            try
            {
                if (_auditChannel is not null && !_auditChannel.TryEnqueue(item.Record))
                {
                    await _auditChannel.EnqueueAsync(item.Record, ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Failed enqueueing CLI guardrail telemetry record.");
            }

            await BroadcastSafeAsync(IpcMessageTypes.VerdictRecorded, item.Dto, ct).ConfigureAwait(false);
        }
    }

    private async Task BroadcastResolvedEventsAsync(IReadOnlyList<CliApprovalResolvedEvent> events, CancellationToken ct)
    {
        foreach (var evt in events)
        {
            await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalResolved, evt, ct).ConfigureAwait(false);
        }
    }

    private async Task BroadcastSafeAsync<T>(string messageType, T payload, CancellationToken ct)
    {
        if (_broadcaster is null)
        {
            return;
        }

        try
        {
            await _broadcaster.BroadcastAsync(messageType, payload, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed broadcasting CLI guard IPC event {MessageType}.", messageType);
        }
    }

    private static GuardAuditItem BuildAuditItem(
        string? workspaceId,
        string? agentId,
        string agentName,
        string projectName,
        string arguments,
        TelemetryDecision decision,
        bool isFromAskPrompt,
        string triggeredRule)
    {
        var now = DateTimeOffset.UtcNow;
        var record = new TelemetryCallRecord(
            Id: $"cli-{Guid.NewGuid():N}"[..20],
            TimestampUtc: now,
            Decision: decision,
            IsFromAskPrompt: isFromAskPrompt,
            WorkspaceId: string.IsNullOrWhiteSpace(workspaceId) ? "system" : workspaceId,
            AgentId: agentId,
            AgentName: agentName,
            ProjectName: projectName,
            Tool: "cli.launch",
            Arguments: string.IsNullOrWhiteSpace(arguments) ? agentName : arguments,
            TriggeredRule: triggeredRule,
            ArgumentLabel: "CLI Execution");

        var dto = TelemetryMapper.ToDto(record, now);
        return new GuardAuditItem(record, dto);
    }

    private static string ResolveProjectLabel(string? workingDirectory)
    {
        if (string.IsNullOrWhiteSpace(workingDirectory))
        {
            return "System-Wide";
        }

        var folder = Path.GetFileName(workingDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        return string.IsNullOrWhiteSpace(folder) ? workingDirectory : folder;
    }

    internal static string BuildPolicySwitchBlockedMessage(string agentName) =>
        $"[AegisX Guardrail] Blocked: '{agentName}' was terminated by AegisX policy.";

    internal static string BuildNewLaunchBlockedMessage(string agentName) =>
        $"[AegisX Guardrail] Blocked: '{agentName}' is blocked by AegisX policy.";

    internal static string BuildUserDeniedMessage(string agentName) =>
        $"[AegisX Guardrail] Blocked: '{agentName}' was denied by user.";

    internal static string BuildDismissedMessage(string agentName) =>
        $"[AegisX Guardrail] Blocked: '{agentName}' was denied because the approval notification was dismissed.";

    internal static string BuildTimeoutMessage(string agentName, bool isAlreadyRunning) =>
        isAlreadyRunning
            ? $"[AegisX Guardrail] Blocked: '{agentName}' was stopped because the keep-running prompt timed out."
            : $"[AegisX Guardrail] Blocked: '{agentName}' was denied because the approval request timed out (no response).";

    internal static string BuildCancelledMessage(string agentName) =>
        $"[AegisX Guardrail] Blocked: '{agentName}' launch was cancelled before approval.";
}
