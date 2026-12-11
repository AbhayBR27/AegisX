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
    private static readonly TimeSpan ConsoleCooldown = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan TerminatedPidCooldown = TimeSpan.FromSeconds(3);

    private readonly record struct ProcessInstanceKey(int Pid, DateTimeOffset CreateTimeUtc);

    private sealed class PendingCliApprovalEntry
    {
        public required CliApprovalPromptDto Prompt { get; init; }
        public required ProcessInstanceKey ProcessKey { get; init; }
        public required IReadOnlyList<int> ChildPids { get; init; }
        public string? WorkspaceId { get; init; }
        public string? AgentId { get; init; }
        public string? ProjectName { get; init; }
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

    private readonly object _sync = new();
    private readonly Dictionary<ProcessInstanceKey, byte> _allowedKeys = new();
    private readonly Dictionary<ProcessInstanceKey, byte> _blockedKeys = new();
    private readonly HashSet<ProcessInstanceKey> _cliRootKeys = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), DateTimeOffset> _handledBlockedInstances = new();
    private readonly ConcurrentDictionary<int, DateTimeOffset> _recentTerminatedPids = new();
    private readonly ConcurrentDictionary<(int? ShellPid, string AgentName), DateTimeOffset> _consoleNotifyCooldowns = new();
    private readonly ConcurrentDictionary<int, byte> _blockedPids = new();
    private readonly Dictionary<string, PendingCliApprovalEntry> _pendingByRequestId = new(StringComparer.Ordinal);
    private readonly Dictionary<ProcessInstanceKey, PendingCliApprovalEntry> _pendingByProcessKey = new();

    private CliExecutionMode _currentMode = CliExecutionMode.Allow;
    private DateTimeOffset _updatedUtc = DateTimeOffset.UtcNow;

    public CliExecutionGuardService(
        IProcessExecutionController processController,
        ILogger<CliExecutionGuardService> logger,
        SqliteConnectionFactory? connectionFactory = null,
        IAgentDiscoveryService? discoveryService = null,
        ITelemetryAuditChannel? auditChannel = null,
        IIpcEventBroadcaster? broadcaster = null)
    {
        _processController = processController ?? throw new ArgumentNullException(nameof(processController));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _connectionFactory = connectionFactory;
        _discoveryService = discoveryService;
        _auditChannel = auditChannel;
        _broadcaster = broadcaster;
    }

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
        var now = DateTimeOffset.UtcNow;
        var resolvedEvents = new List<CliApprovalResolvedEvent>();
        var auditItems = new List<GuardAuditItem>();
        var evictedPids = new List<int>();
        var pendingToTerminate = new List<(PendingCliApprovalEntry Entry, string Message)>();
        var pendingToResume = new List<PendingCliApprovalEntry>();
        var activeCliToTerminate = new List<(DetectedAgentDto Agent, string Message)>();

        await PersistModeAsync(mode, now, ct).ConfigureAwait(false);

        lock (_sync)
        {
            _currentMode = mode;
            _updatedUtc = now;

            if (mode == CliExecutionMode.AskUser)
            {
                // Preserve currently active CLI sessions when entering AskUser so only newly spawned CLIs prompt.
                var snapshotAgents = _discoveryService?.GetCachedSnapshot().Agents ?? [];
                foreach (var agent in snapshotAgents)
                {
                    if (!IsTargetCliAgent(agent))
                    {
                        continue;
                    }

                    _cliRootKeys.Add(BuildProcessKey(agent.Pid));
                    RegisterAllowedProcessTreeLocked(agent.Pid, GetNonMcpChildPids(agent));
                }
            }
            else if (mode == CliExecutionMode.Allow)
            {
                foreach (var entry in _pendingByRequestId.Values.ToList())
                {
                    RemovePendingLocked(entry);
                    _cliRootKeys.Add(entry.ProcessKey);
                RegisterAllowedProcessTreeLocked(entry.Prompt.Pid, entry.ChildPids);
                    pendingToResume.Add(entry);
                    resolvedEvents.Add(new CliApprovalResolvedEvent(
                        entry.Prompt.RequestId,
                        entry.Prompt.Pid,
                        entry.Prompt.AgentName,
                        Allowed: true,
                        Reason: "System policy switched to Allow.",
                        ResolvedUtc: now));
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
                    RemovePendingLocked(entry);
                    long? pendingCreateTicks = entry.ProcessKey.CreateTimeUtc != DateTimeOffset.MinValue
                        ? entry.ProcessKey.CreateTimeUtc.UtcTicks
                        : _processController.GetProcessCreateTimeUtc(entry.Prompt.Pid)?.UtcTicks;
                    MarkBlockedTreeHandledLocked(entry.Prompt.Pid, pendingCreateTicks, entry.ChildPids, now);
                    pendingToTerminate.Add((entry, BuildPolicySwitchBlockedMessage(entry.Prompt.AgentName)));
                    resolvedEvents.Add(new CliApprovalResolvedEvent(
                        entry.Prompt.RequestId,
                        entry.Prompt.Pid,
                        entry.Prompt.AgentName,
                        Allowed: false,
                        Reason: "System policy switched to Block.",
                        ResolvedUtc: now));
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

        // Execute OS process operations outside the lock.
        foreach (var entry in pendingToResume)
        {
            ResumeProcessAndChildren(entry.Prompt.Pid, entry.ChildPids);
        }

        foreach (var (entry, message) in pendingToTerminate)
        {
            ExecuteBlockedTermination(entry.Prompt.Pid, entry.ChildPids, entry.Prompt.ShellPid, entry.Prompt.AgentName, message, now);
            evictedPids.Add(entry.Prompt.Pid);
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

        try { ModeChanged?.Invoke(mode); } catch { }

        return state;
    }

    public async Task<IpcAckResponse> DecidePendingAsync(CliApprovalDecisionRequest request, CancellationToken ct = default)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.RequestId))
        {
            return new IpcAckResponse(false, "RequestId is required.");
        }

        PendingCliApprovalEntry? entry;
        var now = DateTimeOffset.UtcNow;

        lock (_sync)
        {
            if (!_pendingByRequestId.TryGetValue(request.RequestId, out entry))
            {
                return new IpcAckResponse(false, $"CLI approval request '{request.RequestId}' was already resolved or expired.");
            }

            RemovePendingLocked(entry);

            if (request.Allow)
            {
                _cliRootKeys.Add(entry.ProcessKey);
                RegisterAllowedProcessTreeLocked(entry.Prompt.Pid, entry.ChildPids);
            }
            else
            {
                long? createTicks = entry.ProcessKey.CreateTimeUtc != DateTimeOffset.MinValue
                    ? entry.ProcessKey.CreateTimeUtc.UtcTicks
                    : _processController.GetProcessCreateTimeUtc(entry.Prompt.Pid)?.UtcTicks;
                MarkBlockedTreeHandledLocked(entry.Prompt.Pid, createTicks, entry.ChildPids, now);
            }
        }

        bool evicted = false;
        GuardAuditItem auditItem;

        if (request.Allow)
        {
            ResumeProcessAndChildren(entry.Prompt.Pid, entry.ChildPids);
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
            var denyMsg = BuildUserDeniedMessage(entry.Prompt.AgentName);
            ExecuteBlockedTermination(entry.Prompt.Pid, entry.ChildPids, entry.Prompt.ShellPid, entry.Prompt.AgentName, denyMsg, now);
            evicted = true;
            auditItem = BuildAuditItem(
                entry.WorkspaceId,
                entry.AgentId,
                entry.Prompt.AgentName,
                entry.ProjectName ?? ResolveProjectLabel(entry.Prompt.WorkingDirectory),
                entry.Prompt.CommandLine ?? entry.Prompt.ProcessName,
                TelemetryDecision.Blocked,
                isFromAskPrompt: true,
                triggeredRule: "CLI Ask-User Policy (Blocked by User)");
        }

        if (evicted)
        {
            _discoveryService?.EvictTerminatedAgent(entry.Prompt.Pid);
        }

        await RecordAuditItemsAsync([auditItem], ct).ConfigureAwait(false);

        var resolvedEvent = new CliApprovalResolvedEvent(
            entry.Prompt.RequestId,
            entry.Prompt.Pid,
            entry.Prompt.AgentName,
            Allowed: request.Allow,
            Reason: request.Allow ? "Allowed by user." : "Denied by user policy.",
            ResolvedUtc: now);

        await BroadcastSafeAsync(IpcMessageTypes.CliGuardApprovalResolved, resolvedEvent, ct).ConfigureAwait(false);

        return new IpcAckResponse(true, request.Allow ? "CLI execution resumed." : "CLI execution terminated.");
    }

    public async Task EvaluateDiscoveredAgentsAsync(IReadOnlyList<DetectedAgentDto> currentAgents, CancellationToken ct = default)
    {
        if (currentAgents is null)
        {
            return;
        }

        var mode = CurrentMode;
        if (mode == CliExecutionMode.Allow && _pendingByRequestId.Count == 0)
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
            // Clean up pending prompts whose process vanished externally.
            foreach (var pending in _pendingByRequestId.Values.ToList())
            {
                if (!livePids.Contains(pending.Prompt.Pid) &&
                    _processController.GetProcessCreateTimeUtc(pending.Prompt.Pid) is null)
                {
                    RemovePendingLocked(pending);
                    expiredResolved.Add(new CliApprovalResolvedEvent(
                        pending.Prompt.RequestId,
                        pending.Prompt.Pid,
                        pending.Prompt.AgentName,
                        Allowed: false,
                        Reason: "Process exited before user decision.",
                        ResolvedUtc: now));
                }
            }

            if (mode == CliExecutionMode.Allow)
            {
                goto AfterEval;
            }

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
                    if (_pendingByProcessKey.TryGetValue(key, out var existingPending))
                    {
                        RemovePendingLocked(existingPending);
                        expiredResolved.Add(new CliApprovalResolvedEvent(
                            existingPending.Prompt.RequestId,
                            existingPending.Prompt.Pid,
                            existingPending.Prompt.AgentName,
                            Allowed: false,
                            Reason: "System policy is Block.",
                            ResolvedUtc: now));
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

                    if (_pendingByProcessKey.ContainsKey(key) || HasPendingAncestorLocked(agent.Pid))
                    {
                        continue;
                    }

                    var childPids = nonMcpChildren;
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
                        ProjectPath: safeProjectPath);

                    var entry = new PendingCliApprovalEntry
                    {
                        Prompt = prompt,
                        ProcessKey = key,
                        ChildPids = childPids,
                        WorkspaceId = agent.MatchedWorkspaceId,
                        AgentId = agent.MatchedAgentId ?? agent.Id,
                        ProjectName = safeProjectName ?? ResolveProjectLabel(safeProjectPath)
                    };

                    _pendingByRequestId[prompt.RequestId] = entry;
                    _pendingByProcessKey[key] = entry;
                    toPromptAndSuspend.Add((entry, childPids));
                }
            }

            PruneTransientCooldowns(now);

        AfterEval:;
        }

        // Suspend and notify newly detected AskUser targets outside lock.
        foreach (var (entry, childPids) in toPromptAndSuspend)
        {
            SuspendProcessAndChildren(entry.Prompt.Pid, childPids);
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

        if (string.Equals(KernelProcessGraphService.NormalizeProcessName(agent.ProcessName), "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase) ||
            AgentDiscoveryService.IsMcpServerInvocation(agent.CommandLine, agent.ProcessName))
        {
            return false;
        }

        return !_processController.IsProtectedProcess(agent.Pid, agent.ProcessName);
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
        if (rootPid > 4 && !_processController.IsProtectedProcess(rootPid))
        {
            _allowedKeys[BuildProcessKey(rootPid)] = 1;
        }

        if (childPids is null)
        {
            return;
        }

        foreach (int childPid in childPids)
        {
            if (childPid > 4 && !_processController.IsProtectedProcess(childPid))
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
            _blockedPids[rootPid] = 1;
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

            _blockedPids[childPid] = 1;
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
    }

    private void RemovePendingLocked(PendingCliApprovalEntry entry)
    {
        _pendingByRequestId.Remove(entry.Prompt.RequestId);
        _pendingByProcessKey.Remove(entry.ProcessKey);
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
            if (_processController.IsProtectedProcess(parentPid.Value))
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
        $"{agentName} was terminated by AegisX policy.";

    internal static string BuildNewLaunchBlockedMessage(string agentName) =>
        $"{agentName} is blocked by AegisX policy.";

    internal static string BuildUserDeniedMessage(string agentName) =>
        $"{agentName} was denied by user.";
}
