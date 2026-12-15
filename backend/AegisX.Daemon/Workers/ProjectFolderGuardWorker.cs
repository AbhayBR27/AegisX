using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Native;
using AegisX.Daemon.Services;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Workers;

/// <summary>
/// Attaches OS-level FileSystemWatcher + child-process enforcement to guarded workspaces so direct
/// CLI/IDE agents (even outside MCP) have their writes/deletes and child shell commands evaluated against
/// Allow / Block / Ask User rules via <see cref="IPolicyEvaluationService"/>.
/// </summary>
public sealed class ProjectFolderGuardWorker : BackgroundService, IProjectFolderGuardWatcher
{
    private const uint ProcessSuspendResume = 0x0800;
    private static readonly TimeSpan ChildScanInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan EventDebounceWindow = TimeSpan.FromMilliseconds(250);

    private static readonly HashSet<string> MonitoredChildShells = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd",
        "powershell",
        "pwsh",
        "bash",
        "sh",
        "wsl",
        "python",
        "python3",
        "py",
        "curl",
        "wget",
        "bitsadmin",
        "certutil",
        "git",
        "sqlite3",
        "psql",
        "mysql",
        "sqlcmd",
        "mongosh",
        "redis-cli",
        "findstr",
        "rg",
        "ripgrep",
        "grep",
        "egrep",
        "fgrep",
        "ag",
        "ack",
        "where"
    };

    private static readonly HashSet<string> DirectSearchBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "findstr",
        "rg",
        "ripgrep",
        "grep",
        "egrep",
        "fgrep",
        "ag",
        "ack",
        "where"
    };

    private static readonly HashSet<string> DirectDatabaseBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "sqlite3",
        "psql",
        "mysql",
        "sqlcmd",
        "mongosh",
        "redis-cli"
    };

    private static readonly HashSet<string> DirectFetchBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "curl",
        "wget",
        "bitsadmin"
    };

    private static readonly string[] IgnoredFolderSegments =
    [
        "\\.git\\",
        "\\node_modules\\",
        "\\obj\\",
        "\\bin\\",
        "\\.vs\\"
    ];

    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly IRuleSnapshotCache _ruleCache;
    private readonly IAgentDiscoveryService _discoveryService;
    private readonly IPolicyEvaluationService _policyEvaluator;
    private readonly ILogger<ProjectFolderGuardWorker> _logger;
    private readonly WorkspaceClassFolderSyncService? _classFolderSync;
    private readonly KernelProcessGraphService? _processGraph;
    private readonly IProcessExecutionController? _processController;
    private readonly McpConfigWrapperService? _mcpWrapper;
    private readonly ITelemetryRepository? _telemetryRepository;
    private readonly IIpcEventBroadcaster? _broadcaster;
    private readonly ITelemetryAuditChannel? _auditChannel;
    private readonly IProcessTokenInspector? _tokenInspector;
    private readonly IWorkspaceOsGuard? _osGuard;
    private readonly IAgentShimService? _agentShimService;

    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private readonly ConcurrentDictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ProjectWorkspace> _watchedWorkspaces = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentFsEvents = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), byte> _seenChildKeys = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), byte> _terminatedChildKeys = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), byte> _terminatedUnhookedKeys = new();
    private static readonly ConcurrentDictionary<string, DateTimeOffset> InternalWriteSuppressions = new(StringComparer.OrdinalIgnoreCase);
    private CancellationToken _hostToken = CancellationToken.None;

    internal static void SuppressInternalWritePath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return;
        }

        var expiry = DateTimeOffset.UtcNow.AddSeconds(3);
        InternalWriteSuppressions[fullPath] = expiry;
        InternalWriteSuppressions[PolicyEngine.NormalizeWindowsPath(fullPath)] = expiry;
    }

    public ProjectFolderGuardWorker(
        IWorkspaceGuardrailStore guardrailStore,
        IRuleSnapshotCache ruleCache,
        IAgentDiscoveryService discoveryService,
        IPolicyEvaluationService policyEvaluator,
        ILogger<ProjectFolderGuardWorker> logger,
        WorkspaceClassFolderSyncService? classFolderSync = null,
        KernelProcessGraphService? processGraph = null,
        IProcessExecutionController? processController = null,
        McpConfigWrapperService? mcpWrapper = null,
        ITelemetryRepository? telemetryRepository = null,
        IIpcEventBroadcaster? broadcaster = null,
        ITelemetryAuditChannel? auditChannel = null,
        IProcessTokenInspector? tokenInspector = null,
        IWorkspaceOsGuard? osGuard = null,
        IAgentShimService? agentShimService = null)
    {
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _ruleCache = ruleCache ?? throw new ArgumentNullException(nameof(ruleCache));
        _discoveryService = discoveryService ?? throw new ArgumentNullException(nameof(discoveryService));
        _policyEvaluator = policyEvaluator ?? throw new ArgumentNullException(nameof(policyEvaluator));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _classFolderSync = classFolderSync;
        _processGraph = processGraph;
        _processController = processController;
        _mcpWrapper = mcpWrapper;
        _telemetryRepository = telemetryRepository;
        _broadcaster = broadcaster;
        _auditChannel = auditChannel;
        _tokenInspector = tokenInspector;
        _osGuard = osGuard;
        _agentShimService = agentShimService;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Yield immediately so NamedPipeIpcServerWorker starts listening on the pipe without
        // waiting on workspace watcher/ACL/shim synchronization.
        await Task.Yield();

        _hostToken = stoppingToken;
        try
        {
            var initialSnap = _ruleCache.Current;
            IReadOnlyList<ProjectWorkspace> initialWorkspaces;
            if (initialSnap.Version > 0 && !initialSnap.IsTamperedDenyAll)
            {
                initialWorkspaces = initialSnap.Workspaces;
            }
            else
            {
                initialWorkspaces = _guardrailStore.LoadAllWorkspaces();
                WorkspacePathHierarchy.ApplyHierarchyMetadata(initialWorkspaces);
            }

            if (_classFolderSync is not null)
            {
                foreach (var ws in initialWorkspaces.Where(w => !string.IsNullOrWhiteSpace(w.Path) && Directory.Exists(w.Path)))
                {
                    _classFolderSync.SyncWorkspace(ws);
                }

                _classFolderSync.SyncAllWorkspacesHooks(initialWorkspaces);
            }
            else if (_mcpWrapper is not null)
            {
                foreach (var ws in initialWorkspaces.Where(w => !string.IsNullOrWhiteSpace(w.Path) && Directory.Exists(w.Path)))
                {
                    if (ws.EffectiveGuardAttached)
                    {
                        _mcpWrapper.SyncWorkspaceHooks(ws);
                    }
                    else
                    {
                        _mcpWrapper.RemoveWorkspaceHooks(ws);
                    }
                }
            }

            await SyncWatchersAsync(stoppingToken).ConfigureAwait(false);
            if (_osGuard is not null)
            {
                await _osGuard.SyncAllWorkspacesAsync(initialWorkspaces, stoppingToken).ConfigureAwait(false);
            }

            if (_agentShimService is not null)
            {
                await _agentShimService.EnsureShimsSynchronizedAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Non-fatal error during initial ProjectFolderGuardWorker startup sync.");
        }

        using var timer = new PeriodicTimer(ChildScanInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await EnforceGuardedChildProcessesAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        finally
        {
            DisposeAllWatchers();
        }
    }

    public async Task SyncWatchersAsync(CancellationToken ct = default)
    {
        await _syncGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var snap = _ruleCache.Current;
            IReadOnlyList<ProjectWorkspace> workspaces;
            if (snap.Version > 0 && !snap.IsTamperedDenyAll)
            {
                workspaces = snap.Workspaces;
            }
            else
            {
                workspaces = _guardrailStore.LoadAllWorkspaces();
                WorkspacePathHierarchy.ApplyHierarchyMetadata(workspaces);
            }

            var activeWs = workspaces
                .Where(w => w.EffectiveGuardAttached &&
                            !string.IsNullOrWhiteSpace(w.Path) &&
                            Directory.Exists(w.Path))
                .ToDictionary(w => w.Id, StringComparer.OrdinalIgnoreCase);

            foreach (var existingId in _watchers.Keys.ToArray())
            {
                if (!activeWs.TryGetValue(existingId, out var nextWs) ||
                    (_watchedWorkspaces.TryGetValue(existingId, out var prevWs) &&
                     !string.Equals(prevWs.Path, nextWs.Path, StringComparison.OrdinalIgnoreCase)))
                {
                    RemoveWatcherLocked(existingId);
                }
            }

            foreach (var (wsId, ws) in activeWs)
            {
                _watchedWorkspaces[wsId] = ws;
                if (_watchers.ContainsKey(wsId))
                {
                    continue;
                }

                try
                {
                    var watcher = new FileSystemWatcher(ws.Path)
                    {
                        IncludeSubdirectories = true,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime
                    };

                    watcher.Created += (_, e) => HandleFsEvent(ws.Id, "write_file", e.FullPath);
                    watcher.Changed += (_, e) => HandleFsEvent(ws.Id, "write_file", e.FullPath);
                    watcher.Deleted += (_, e) => HandleFsEvent(ws.Id, "delete_file", e.FullPath);
                    watcher.Renamed += (_, e) => HandleFsEvent(ws.Id, "write_file", e.FullPath);
                    watcher.EnableRaisingEvents = true;

                    _watchers[wsId] = watcher;
                    _logger.LogInformation("Attached OS FileSystemWatcher guard for workspace '{WorkspaceName}' ({Path}).", ws.Name, ws.Path);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed attaching FileSystemWatcher for '{WorkspacePath}'.", ws.Path);
                }
            }
        }
        finally
        {
            _syncGate.Release();
        }
    }

    private void HandleFsEvent(string workspaceId, string toolName, string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || ShouldIgnorePath(fullPath))
        {
            return;
        }

        if (!_watchedWorkspaces.TryGetValue(workspaceId, out var workspace) || !workspace.EffectiveGuardAttached)
        {
            return;
        }

        // Tamper restoration for .agent-rules/ rule folder inside guarded project
        if (ToolActionMapper.IsInsideClassRuleFolder(workspace.Path, fullPath))
        {
            _classFolderSync?.SyncWorkspace(workspace);
            var tamperAgent = workspace.Agents.FirstOrDefault(a => a.GuardAttached)
                ?? workspace.Agents.FirstOrDefault();
            var tamperReq = new ToolEvaluateRequest(
                CallId: $"cls-{Guid.NewGuid():N}"[..16],
                AgentId: tamperAgent?.Id ?? $"runtime-{workspace.Id}",
                Tool: toolName,
                ArgumentsJson: JsonSerializer.Serialize(new { path = fullPath }),
                ArgumentsSummary: fullPath,
                WorkspacePath: workspace.Path,
                AgentName: tamperAgent?.Name ?? "Workspace Agent");
            _ = Task.Run(() => _policyEvaluator.EvaluateToolCallAsync(tamperReq, _hostToken));
            return;
        }

        // Only correlate direct CLI/agent workspace activity when an AI agent is actively running in/on this workspace.
        var detectedSnapshot = _discoveryService.GetCachedSnapshot();
        var matchingDetectedAgent = detectedSnapshot.Agents.FirstOrDefault(a =>
            string.Equals(a.MatchedWorkspaceId, workspace.Id, StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrWhiteSpace(a.WorkingDirectory) &&
             PolicyEngine.NormalizeWindowsPath(a.WorkingDirectory).StartsWith(
                 PolicyEngine.NormalizeWindowsPath(workspace.Path), StringComparison.Ordinal)));

        // If the agent is already wrapped by an active AegisX.McpProxy session, MCP intercepts tool calls directly without double-prompting.
        if (matchingDetectedAgent is null || !string.IsNullOrWhiteSpace(matchingDetectedAgent.GuardedProxyId))
        {
            return;
        }

        var debounceKey = $"{workspaceId}|{toolName}|{fullPath}";
        var now = DateTimeOffset.UtcNow;
        if (_recentFsEvents.TryGetValue(debounceKey, out var lastUtc) && (now - lastUtc) < EventDebounceWindow)
        {
            return;
        }
        _recentFsEvents[debounceKey] = now;

        var configuredAgent = (!string.IsNullOrWhiteSpace(matchingDetectedAgent.MatchedAgentId)
            ? workspace.Agents.FirstOrDefault(a => string.Equals(a.Id, matchingDetectedAgent.MatchedAgentId, StringComparison.OrdinalIgnoreCase))
            : null) ?? workspace.Agents.FirstOrDefault(a => string.Equals(a.Name, matchingDetectedAgent.Name, StringComparison.OrdinalIgnoreCase));

        _ = Task.Run(async () =>
        {
            try
            {
                var req = new ToolEvaluateRequest(
                    CallId: $"fs-{Guid.NewGuid():N}"[..16],
                    AgentId: configuredAgent?.Id ?? matchingDetectedAgent.MatchedAgentId ?? matchingDetectedAgent.Id,
                    Tool: toolName,
                    ArgumentsJson: JsonSerializer.Serialize(new { path = fullPath }),
                    ArgumentsSummary: fullPath,
                    WorkspacePath: workspace.Path,
                    AgentName: configuredAgent?.Name ?? matchingDetectedAgent.Name);

                await _policyEvaluator.EvaluateToolCallAsync(req, _hostToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "OS FileSystemWatcher guardrail evaluation error for '{Path}'.", fullPath);
            }
        });
    }

    private async Task EnforceGuardedChildProcessesAsync(CancellationToken ct)
    {
        var snapshot = _discoveryService.GetCachedSnapshot();
        await EnforceUnhookedAgentsAsync(snapshot, globalAgyHooksPathOverride: null, ct).ConfigureAwait(false);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var guardedAgentsByPid = new Dictionary<int, DetectedAgentDto>();
        var mcpServerPids = new HashSet<int>();
        foreach (var agentDto in snapshot.Agents)
        {
            if (agentDto.IsMcpServer)
            {
                if (agentDto.Pid > 4)
                {
                    mcpServerPids.Add(agentDto.Pid);
                }
                continue;
            }

            if (agentDto.McpChildPids is not null)
            {
                foreach (var mcpPid in agentDto.McpChildPids)
                {
                    if (mcpPid > 4)
                    {
                        mcpServerPids.Add(mcpPid);
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(agentDto.MatchedWorkspaceId))
            {
                continue;
            }

            if (agentDto.Pid > 4 && agentDto.Pid != agentDto.ShellPid)
            {
                guardedAgentsByPid[agentDto.Pid] = agentDto;
            }

            if (agentDto.ChildPids is not null)
            {
                foreach (var childPid in agentDto.ChildPids)
                {
                    if (childPid > 4 && childPid != agentDto.ShellPid && !mcpServerPids.Contains(childPid))
                    {
                        guardedAgentsByPid.TryAdd(childPid, agentDto);
                    }
                }
            }
        }

        if (guardedAgentsByPid.Count == 0)
        {
            return;
        }

        var processList = NtProcessReader.CaptureSystemProcessesSafe();
        var liveKeys = new HashSet<(int Pid, long CreateTimeTicks)>(processList.Count);
        var liveParentByPid = new Dictionary<int, int>(processList.Count);
        var liveImageByPid = new Dictionary<int, string>(processList.Count);
        foreach (var entry in processList)
        {
            if (entry.Pid > 4)
            {
                liveParentByPid[entry.Pid] = entry.ParentPid;
                liveImageByPid[entry.Pid] = entry.ImageName;
            }
        }

        var activeRootKeys = guardedAgentsByPid.Keys.ToArray();

        foreach (var procEntry in processList)
        {
            int pid = procEntry.Pid;
            int parentPid = procEntry.ParentPid;
            string exeName = procEntry.ImageName;
            long createTicks = procEntry.CreateTimeUtc == DateTimeOffset.MinValue
                ? 0L
                : procEntry.CreateTimeUtc.UtcTicks;
            var childKey = (pid, createTicks);
            liveKeys.Add(childKey);

            if (pid <= 4 || pid == Environment.ProcessId || mcpServerPids.Contains(pid))
            {
                continue;
            }

            var cleanExe = Path.GetFileNameWithoutExtension(exeName);
            if (!MonitoredChildShells.Contains(cleanExe))
            {
                continue;
            }

            if (!_seenChildKeys.TryAdd(childKey, 0) || _terminatedChildKeys.ContainsKey(childKey))
            {
                continue;
            }

            // Never inspect the agent's own parent shell PID (human's interactive tab shell) or
            // AegisX.LaunchShim wrapper chains.
            if (IsLaunchShimWrapperProcess(pid, parentPid, cleanExe, liveParentByPid, liveImageByPid))
            {
                continue;
            }

            DetectedAgentDto? parentAgent = null;
            if (_processGraph is not null)
            {
                if (_processGraph.IsAgentSubtreeProcess(pid, activeRootKeys, out int matchedPid, liveParentByPid))
                {
                    guardedAgentsByPid.TryGetValue(matchedPid, out parentAgent);
                }
            }
            else if (guardedAgentsByPid.TryGetValue(parentPid, out var directParent))
            {
                parentAgent = directParent;
            }

            // Skip processes that are NOT descendants of an active detected AI agent (e.g. human terminals).
            if (parentAgent is null || pid == parentAgent.Pid || pid == parentAgent.ShellPid)
            {
                continue;
            }

            ProjectWorkspace? workspace = null;
            if (!string.IsNullOrWhiteSpace(parentAgent.MatchedWorkspaceId))
            {
                var cacheSnap = _ruleCache.Current;
                if (cacheSnap.Version > 0 && cacheSnap.WorkspacesById.TryGetValue(parentAgent.MatchedWorkspaceId, out var cachedWs))
                {
                    workspace = cachedWs;
                }
                else
                {
                    var all = _guardrailStore.LoadAllWorkspaces();
                    WorkspacePathHierarchy.ApplyHierarchyMetadata(all);
                    workspace = all.FirstOrDefault(w => string.Equals(w.Id, parentAgent.MatchedWorkspaceId, StringComparison.OrdinalIgnoreCase));
                }
            }
            if (workspace is null || !workspace.EffectiveGuardAttached)
            {
                continue;
            }

            var agent = HardenedPolicyEvaluator.FindConfiguredAgent(
                workspace,
                parentAgent.MatchedAgentId,
                parentAgent.Name,
                parentAgent.ProcessName);

            if (agent is not null && !agent.GuardAttached)
            {
                continue;
            }

            bool isRestrictedAgent = _tokenInspector is not null && _tokenInspector.IsProcessTokenRestricted(parentAgent.Pid);
            GetCustomizedShellPolicy(agent, out bool hasExplicitExecBlock, out bool hasExplicitExecAsk, out bool hasShellRegex);
            var normalizedBasicRules = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules);
            bool IsBasicToolBlocked(string canonicalBasicTool)
            {
                var overridePerm = (agent?.OverrideBasicRules ?? false)
                    ? agent.Permissions.FirstOrDefault(p =>
                        string.Equals(ToolActionMapper.NormalizeTool(p.Tool), canonicalBasicTool, StringComparison.OrdinalIgnoreCase))
                    : null;
                var wsRule = normalizedBasicRules.FirstOrDefault(r =>
                    string.Equals(ToolActionMapper.NormalizeTool(r.Tool), canonicalBasicTool, StringComparison.OrdinalIgnoreCase));
                return (overridePerm?.Decision ?? wsRule?.Decision) == PolicyRuleDecision.Block;
            }

            bool hasBlockedSearch = IsBasicToolBlocked(ToolActionMapper.SearchFile);

            bool IsCommandBlocked(string canonicalTool) =>
                agent?.Permissions.Any(p =>
                    string.Equals(ToolActionMapper.NormalizeTool(p.Tool), canonicalTool, StringComparison.OrdinalIgnoreCase) &&
                    p.Decision == PolicyRuleDecision.Block) ?? false;

            var commandLine = NtProcessReader.ReadPebDetailsSafe(pid, includeEnvironment: false).CommandLine ?? cleanExe;
            string? toolOverride = null;

            // Direct single-purpose CLI binaries (DB CLIs, fetch downloaders, mutating git invocations) map cleanly to their own command rule.
            if (DirectDatabaseBinaries.Contains(cleanExe))
            {
                if (!IsCommandBlocked(ToolActionMapper.DatabaseQuery))
                {
                    continue;
                }

                toolOverride = ToolActionMapper.DatabaseQuery;
            }
            else if (DirectFetchBinaries.Contains(cleanExe) ||
                     (string.Equals(cleanExe, "certutil", StringComparison.OrdinalIgnoreCase) &&
                      commandLine.Contains("urlcache", StringComparison.OrdinalIgnoreCase)))
            {
                if (!IsCommandBlocked(ToolActionMapper.FetchUrl))
                {
                    continue;
                }

                toolOverride = ToolActionMapper.FetchUrl;
            }
            else if (string.Equals(cleanExe, "git", StringComparison.OrdinalIgnoreCase))
            {
                // Preserve read-only git inspection (status/diff/log/branch); intercept ONLY mutating git commands.
                bool isMutatingGit = ToolActionMapper.ClassifyShellCommandTools(commandLine)
                    .Contains(ToolActionMapper.GitCommit, StringComparer.OrdinalIgnoreCase);
                if (!isMutatingGit || !IsCommandBlocked(ToolActionMapper.GitCommit))
                {
                    continue;
                }

                toolOverride = ToolActionMapper.GitCommit;
            }
            else if (!hasExplicitExecBlock && !hasExplicitExecAsk && !hasShellRegex)
            {
                string? matchedBlockedCmdTool = ToolActionMapper.ClassifyShellCommandTools(commandLine)
                    .FirstOrDefault(IsCommandBlocked);

                if (matchedBlockedCmdTool is not null)
                {
                    toolOverride = matchedBlockedCmdTool;
                }
                else if (hasBlockedSearch && DirectSearchBinaries.Contains(cleanExe))
                {
                    toolOverride = ToolActionMapper.SearchFile;
                }
                else
                {
                    string? matchedBlockedBasicTool = ToolActionMapper.ClassifyShellBasicTools(commandLine)
                        .FirstOrDefault(IsBasicToolBlocked);
                    if (matchedBlockedBasicTool is not null)
                    {
                        toolOverride = matchedBlockedBasicTool;
                    }
                    else if (isRestrictedAgent)
                    {
                        // Kernel-guarded restricted agents have read_file & list_directory enforced at NTFS level;
                        // skip idle/benign background child shells to prevent flicker or bogus timeouts.
                        continue;
                    }
                }
            }

            _ = EvaluateChildShellCommandAsync(
                pid,
                createTicks,
                agent?.Id ?? parentAgent.MatchedAgentId ?? parentAgent.Id,
                commandLine,
                workspace.Path,
                agent?.Name ?? parentAgent.Name,
                parentAgent.ShellPid,
                suppressConsoleAttach: true,
                suppressUnconfiguredAskPrompt: !hasExplicitExecAsk,
                suppressShellBasicRuleInheritance: isRestrictedAgent,
                ct,
                toolOverride);
        }

        foreach (var knownKey in _seenChildKeys.Keys)
        {
            if (!liveKeys.Contains(knownKey))
            {
                _seenChildKeys.TryRemove(knownKey, out _);
                _terminatedChildKeys.TryRemove(knownKey, out _);
            }
        }

        return;
    }

    internal async Task EnforceUnhookedAgentsAsync(
        DetectedAgentsSnapshotDto? snapshotOverride = null,
        string? globalAgyHooksPathOverride = null,
        CancellationToken ct = default)
    {
        var snapshot = snapshotOverride ?? _discoveryService.GetCachedSnapshot();
        if (snapshot.Agents.Count == 0)
        {
            return;
        }

        var ruleSnap = _ruleCache.Current;
        IReadOnlyList<ProjectWorkspace> workspaces = ruleSnap.Version > 0 && !ruleSnap.IsTamperedDenyAll
            ? ruleSnap.Workspaces
            : _guardrailStore.LoadAllWorkspaces();

        var activeKeys = new HashSet<(int Pid, long CreateTimeTicks)>();
        foreach (var agentDto in snapshot.Agents)
        {
            if (agentDto.Pid <= 4 ||
                agentDto.Pid == Environment.ProcessId ||
                agentDto.IsMcpServer ||
                !string.Equals(agentDto.AgentArchetype, "Agentic CLI", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (_processController is not null &&
                _processController.IsProtectedProcess(agentDto.Pid, agentDto.ProcessName))
            {
                continue;
            }

            var workspace = ResolveWorkspaceForDetectedAgent(agentDto, workspaces);
            if (workspace is null || !workspace.EffectiveGuardAttached)
            {
                continue;
            }

            var configuredAgent = HardenedPolicyEvaluator.FindConfiguredAgent(
                workspace,
                agentDto.MatchedAgentId,
                agentDto.Name,
                agentDto.ProcessName);

            if (configuredAgent is not null && !configuredAgent.GuardAttached)
            {
                continue;
            }

            if (!HasAnyBlockedBasicRule(workspace, configuredAgent))
            {
                continue;
            }

            if (_tokenInspector is not null && _tokenInspector.IsProcessTokenRestricted(agentDto.Pid))
            {
                // Process runs under an AegisX S-1-5-12 restricted token: Windows NTFS kernel ACLs
                // already enforce read_file/list_directory blocks in <0.1 ms, so keep the agent alive
                // to report Access Denied cleanly without premature termination.
                continue;
            }

            if (IsHookGovernedAgent(agentDto, workspace, globalAgyHooksPathOverride))
            {
                continue;
            }

            long createTicks = 0L;
            var createUtc = _processController?.GetProcessCreateTimeUtc(agentDto.Pid)
                ?? (OperatingSystem.IsWindows() ? NtProcessReader.TryGetProcessStartTimeUtcSafe(agentDto.Pid) : null);
            if (createUtc.HasValue && createUtc.Value != DateTimeOffset.MinValue)
            {
                createTicks = createUtc.Value.UtcTicks;
            }

            var key = (agentDto.Pid, createTicks);
            activeKeys.Add(key);
            if (!_terminatedUnhookedKeys.TryAdd(key, 0))
            {
                continue;
            }

            var blockMessage =
                $"[AegisX Guardrail] AegisX FORBIDDEN: Unhooked AI agent '{agentDto.Name}' is forbidden from accessing guarded folder '{workspace.Path}' while read/list/search rules are blocked.";

            var mcpSet = agentDto.McpChildPids is { Count: > 0 }
                ? new HashSet<int>(agentDto.McpChildPids)
                : null;

            IReadOnlyList<int>? safeChildPids = null;
            if (agentDto.ChildPids is { Count: > 0 })
            {
                safeChildPids = agentDto.ChildPids
                    .Where(c =>
                        c > 4 &&
                        c != agentDto.ShellPid &&
                        (mcpSet is null || !mcpSet.Contains(c)) &&
                        (_processController is null || !_processController.IsProtectedProcess(c)))
                    .ToArray();
            }

            await RecordUnhookedBlockTelemetryAsync(
                workspace,
                configuredAgent?.Id ?? agentDto.MatchedAgentId ?? agentDto.Id,
                agentDto.Name,
                agentDto.CommandLine ?? agentDto.ProcessName,
                blockMessage,
                ct).ConfigureAwait(false);

            if (_processController is not null)
            {
                _processController.WriteTerminalErrorAndTerminate(
                    agentDto.Pid,
                    safeChildPids,
                    agentDto.ShellPid,
                    blockMessage,
                    terminateAfterWrite: true);
            }
            else if (OperatingSystem.IsWindows())
            {
                _ = NtProcessReader.TryWriteRedirectedStderrSafe(agentDto.Pid, blockMessage);
                TryKillProcessTree(agentDto.Pid);
            }
        }

        // Remove stale keys for PIDs no longer active cleanly so recycled PIDs cannot collide.
        foreach (var existingKey in _terminatedUnhookedKeys.Keys)
        {
            if (!activeKeys.Contains(existingKey) &&
                !snapshot.Agents.Any(a => a.Pid == existingKey.Pid))
            {
                _terminatedUnhookedKeys.TryRemove(existingKey, out _);
            }
        }
    }

    internal static bool IsHookGovernedAgent(
        DetectedAgentDto agent,
        ProjectWorkspace workspace,
        string? globalAgyHooksPathOverride = null)
    {
        ArgumentNullException.ThrowIfNull(agent);
        ArgumentNullException.ThrowIfNull(workspace);

        if (agent.IsMcpServer)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(agent.GuardedProxyId))
        {
            return true;
        }

        var name = agent.Name ?? string.Empty;
        var proc = agent.ProcessName ?? string.Empty;
        var cmd = agent.CommandLine ?? string.Empty;

        if (MatchesClient(name, proc, cmd, "antigravity", "agy"))
        {
            return HookFileContainsAegis(Path.Combine(workspace.Path, ".agents", "hooks.json")) ||
                   HookFileContainsAegis(ResolveGlobalAgyHooksPath(globalAgyHooksPathOverride));
        }

        if (MatchesClient(name, proc, cmd, "claude"))
        {
            return HookFileContainsAegis(Path.Combine(workspace.Path, ".claude", "settings.local.json"));
        }

        if (MatchesClient(name, proc, cmd, "gemini"))
        {
            return HookFileContainsAegis(Path.Combine(workspace.Path, ".gemini", "settings.json"));
        }

        if (MatchesClient(name, proc, cmd, "copilot"))
        {
            return HookFileContainsAegis(Path.Combine(workspace.Path, ".github", "hooks", "aegisx.json"));
        }

        if (MatchesClient(name, proc, cmd, "cursor"))
        {
            return HookFileContainsAegis(Path.Combine(workspace.Path, ".cursor", "hooks.json"));
        }

        if (MatchesClient(name, proc, cmd, "windsurf"))
        {
            return HookFileContainsAegis(Path.Combine(workspace.Path, ".windsurf", "hooks.json"));
        }

        return false;
    }

    private static bool MatchesClient(string name, string proc, string cmd, params string[] tokens)
    {
        foreach (var token in tokens)
        {
            if (name.Contains(token, StringComparison.OrdinalIgnoreCase) ||
                proc.Contains(token, StringComparison.OrdinalIgnoreCase) ||
                cmd.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HookFileContainsAegis(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return false;
        }

        try
        {
            return File.ReadAllText(path).Contains("AegisX.HookBridge", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static string ResolveGlobalAgyHooksPath(string? overridePath)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return Path.GetFullPath(overridePath.Trim());
        }

        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".gemini",
            "config",
            "hooks.json");
    }

    private static ProjectWorkspace? ResolveWorkspaceForDetectedAgent(
        DetectedAgentDto agent,
        IReadOnlyList<ProjectWorkspace> workspaces)
    {
        if (!string.IsNullOrWhiteSpace(agent.MatchedWorkspaceId))
        {
            var direct = workspaces.FirstOrDefault(w =>
                string.Equals(w.Id, agent.MatchedWorkspaceId, StringComparison.OrdinalIgnoreCase));
            if (direct is not null)
            {
                return direct;
            }
        }

        var pathCandidate = !string.IsNullOrWhiteSpace(agent.ProjectPath)
            ? agent.ProjectPath
            : agent.WorkingDirectory;
        if (string.IsNullOrWhiteSpace(pathCandidate))
        {
            return null;
        }

        var normCandidate = PolicyEngine.NormalizeWindowsPath(pathCandidate);
        ProjectWorkspace? best = null;
        int bestLen = -1;
        foreach (var ws in workspaces)
        {
            if (string.IsNullOrWhiteSpace(ws.Path))
            {
                continue;
            }

            var normRoot = PolicyEngine.NormalizeWindowsPath(ws.Path);
            if ((string.Equals(normCandidate, normRoot, StringComparison.OrdinalIgnoreCase) ||
                 normCandidate.StartsWith($"{normRoot}\\", StringComparison.OrdinalIgnoreCase)) &&
                normRoot.Length > bestLen)
            {
                bestLen = normRoot.Length;
                best = ws;
            }
        }

        return best;
    }

    private static bool HasAnyBlockedBasicRule(ProjectWorkspace workspace, AgentConfig? configuredAgent)
    {
        var basicByTool = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules)
            .ToDictionary(r => r.Tool, r => r.Decision, StringComparer.OrdinalIgnoreCase);

        foreach (var basicTool in ToolActionMapper.BasicRuleTools)
        {
            var agentOverride = configuredAgent is { OverrideBasicRules: true }
                ? configuredAgent.Permissions.FirstOrDefault(p =>
                    string.Equals(ToolActionMapper.NormalizeTool(p.Tool), basicTool, StringComparison.OrdinalIgnoreCase))
                : null;

            var effectiveDecision = agentOverride?.Decision
                ?? (basicByTool.TryGetValue(basicTool, out var projectDecision)
                    ? projectDecision
                    : PolicyRuleDecision.Allow);

            if (effectiveDecision == PolicyRuleDecision.Block)
            {
                return true;
            }
        }

        return false;
    }

    private async Task RecordUnhookedBlockTelemetryAsync(
        ProjectWorkspace workspace,
        string agentId,
        string agentName,
        string commandDisplay,
        string triggeredRule,
        CancellationToken ct)
    {
        if (_telemetryRepository is null && _broadcaster is null && _auditChannel is null)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var record = new TelemetryCallRecord(
            Id: $"call-{Guid.NewGuid():N}"[..20],
            TimestampUtc: now,
            Decision: TelemetryDecision.Blocked,
            IsFromAskPrompt: false,
            WorkspaceId: workspace.Id,
            AgentId: agentId,
            AgentName: agentName,
            ProjectName: workspace.Name,
            Tool: "agent_launch",
            Arguments: string.IsNullOrWhiteSpace(commandDisplay) ? agentName : commandDisplay,
            TriggeredRule: triggeredRule,
            ArgumentLabel: "Blocked Unhooked Agent");

        try
        {
            if (_auditChannel is not null)
            {
                if (!_auditChannel.TryEnqueue(record))
                {
                    await _auditChannel.EnqueueAsync(record, ct).ConfigureAwait(false);
                }
            }
            else if (_telemetryRepository is not null)
            {
                await _telemetryRepository.InsertAsync(record, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to persist unhooked agent telemetry for '{AgentName}'.", agentName);
        }

        if (_broadcaster is not null)
        {
            try
            {
                await _broadcaster.BroadcastAsync(IpcMessageTypes.VerdictRecorded, TelemetryMapper.ToDto(record, now), ct)
                    .ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Failed to broadcast unhooked agent verdict for '{AgentName}'.", agentName);
            }
        }
    }

    internal Task<ToolDecisionResponse> EvaluateChildShellCommandAsync(
        int childPid,
        string agentId,
        string commandLine,
        CancellationToken ct) =>
        EvaluateChildShellCommandAsync(childPid, 0L, agentId, commandLine, workspacePath: null, agentName: null, parentShellPid: null, ct);

    internal Task<ToolDecisionResponse> EvaluateChildShellCommandAsync(
        int childPid,
        string agentId,
        string commandLine,
        string? workspacePath,
        string? agentName,
        CancellationToken ct) =>
        EvaluateChildShellCommandAsync(childPid, 0L, agentId, commandLine, workspacePath, agentName, parentShellPid: null, ct);

    internal Task<ToolDecisionResponse> EvaluateChildShellCommandAsync(
        int childPid,
        long createTimeTicks,
        string agentId,
        string commandLine,
        string? workspacePath,
        string? agentName,
        int? parentShellPid,
        CancellationToken ct) =>
        EvaluateChildShellCommandAsync(
            childPid,
            createTimeTicks,
            agentId,
            commandLine,
            workspacePath,
            agentName,
            parentShellPid,
            suppressConsoleAttach: false,
            suppressUnconfiguredAskPrompt: true,
            suppressShellBasicRuleInheritance: false,
            ct);

    internal async Task<ToolDecisionResponse> EvaluateChildShellCommandAsync(
        int childPid,
        long createTimeTicks,
        string agentId,
        string commandLine,
        string? workspacePath,
        string? agentName,
        int? parentShellPid,
        bool suppressConsoleAttach,
        bool suppressUnconfiguredAskPrompt,
        bool suppressShellBasicRuleInheritance,
        CancellationToken ct,
        string? toolOverride = null)
    {
        bool suspended = TrySuspendProcess(childPid);
        try
        {
            var effectiveTool = string.IsNullOrWhiteSpace(toolOverride) ? "execute_command" : toolOverride.Trim();
            var req = new ToolEvaluateRequest(
                CallId: $"proc-{childPid}-{Guid.NewGuid():N}"[..16],
                AgentId: agentId,
                Tool: effectiveTool,
                ArgumentsJson: JsonSerializer.Serialize(new { command = commandLine }),
                ArgumentsSummary: commandLine,
                WorkspacePath: workspacePath,
                AgentName: agentName,
                SuppressUnconfiguredAskPrompt: suppressUnconfiguredAskPrompt,
                SuppressShellBasicRuleInheritance: suppressShellBasicRuleInheritance);

            var outcome = await _policyEvaluator.EvaluateToolCallAsync(req, ct).ConfigureAwait(false);
            if (outcome.TelemetryDecision == TelemetryDecision.Blocked)
            {
                var termKey = (childPid, createTimeTicks);
                if (_terminatedChildKeys.TryAdd(termKey, 0))
                {
                    var blockReason = string.IsNullOrWhiteSpace(outcome.Reason)
                        ? "Command blocked by AegisX guardrails."
                        : outcome.Reason.Trim();
                    var terminalLine = blockReason.StartsWith("[AegisX Guardrail]", StringComparison.OrdinalIgnoreCase)
                        ? blockReason
                        : $"[AegisX Guardrail] {blockReason}";

                    if (suppressConsoleAttach)
                    {
                        // Keep the parent TUI agent console untouched — terminate only the blocked child quietly.
                        if (_processController is not null)
                        {
                            _processController.TerminateProcessTree(childPid, parentShellPid);
                        }
                        else
                        {
                            TryKillProcessTree(childPid);
                        }
                    }
                    else if (_processController is not null)
                    {
                        _processController.WriteTerminalErrorAndTerminate(
                            childPid,
                            childPids: null,
                            fallbackShellPid: parentShellPid,
                            terminalLine,
                            terminateAfterWrite: true);
                    }
                    else
                    {
                        _ = NtProcessReader.TryWriteRedirectedStderrSafe(childPid, terminalLine);
                        TryKillProcessTree(childPid);
                    }
                }
            }
            else if (suspended)
            {
                TryResumeProcess(childPid);
            }

            return outcome;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Child shell evaluation failed for PID {Pid}; resuming/cleaning safely.", childPid);
            if (suspended)
            {
                TryResumeProcess(childPid);
            }
            throw;
        }
    }

    internal static bool IsLaunchShimWrapperProcess(
        int pid,
        int parentPid,
        string cleanExe,
        IReadOnlyDictionary<int, int> liveParentByPid,
        IReadOnlyDictionary<int, string> liveImageByPid)
    {
        var currentModule = NtProcessReader.ReadPebDetailsSafe(pid, includeEnvironment: false).ImagePathName;
        if (string.Equals(cleanExe, "aegisx.launchshim", StringComparison.OrdinalIgnoreCase) ||
            KernelProcessGraphService.IsAegisShimExecutablePath(currentModule))
        {
            return true;
        }

        // Also skip direct cmd.exe /d /c wrappers spawned immediately by AegisX.LaunchShim.
        if (string.Equals(cleanExe, "cmd", StringComparison.OrdinalIgnoreCase) && parentPid > 4)
        {
            if (liveImageByPid.TryGetValue(parentPid, out var parentImg))
            {
                var parentClean = KernelProcessGraphService.NormalizeProcessName(parentImg);
                var parentModule = NtProcessReader.ReadPebDetailsSafe(parentPid, includeEnvironment: false).ImagePathName;
                if (string.Equals(parentClean, "aegisx.launchshim", StringComparison.OrdinalIgnoreCase) ||
                    KernelProcessGraphService.IsAegisShimExecutablePath(parentModule))
                {
                    return true;
                }
            }
        }

        // Check up to 3 hops up for an active shim parent wrapping a batch script.
        int cursor = parentPid;
        var visited = new HashSet<int> { pid };
        for (int depth = 0; depth < 3 && cursor > 4 && visited.Add(cursor); depth++)
        {
            if (liveImageByPid.TryGetValue(cursor, out var ancImg) &&
                string.Equals(KernelProcessGraphService.NormalizeProcessName(ancImg), "aegisx.launchshim", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!liveParentByPid.TryGetValue(cursor, out int nextParent))
            {
                break;
            }
            cursor = nextParent;
        }

        return false;
    }

    internal static void GetCustomizedShellPolicy(
        AgentConfig? agent,
        out bool hasExplicitExecBlock,
        out bool hasExplicitExecAsk,
        out bool hasShellRegex)
    {
        hasExplicitExecBlock = false;
        hasExplicitExecAsk = false;
        hasShellRegex = agent is not null && agent.ShellRegexPatterns.Count > 0;

        if (agent is null)
        {
            return;
        }

        foreach (var perm in agent.Permissions)
        {
            if (!perm.IsCustomized)
            {
                continue;
            }

            var canonical = ToolActionMapper.NormalizeTool(perm.Tool);
            if (!string.Equals(canonical, ToolActionMapper.ExecuteCommand, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (perm.Decision == PolicyRuleDecision.Block)
            {
                hasExplicitExecBlock = true;
            }
            else if (perm.Decision == PolicyRuleDecision.Ask)
            {
                hasExplicitExecAsk = true;
            }
        }
    }

    private static bool ShouldIgnorePath(string fullPath)
    {
        var now = DateTimeOffset.UtcNow;
        var normPath = PolicyEngine.NormalizeWindowsPath(fullPath);
        if ((InternalWriteSuppressions.TryGetValue(fullPath, out var rawExp) && rawExp > now) ||
            (InternalWriteSuppressions.TryGetValue(normPath, out var normExp) && normExp > now))
        {
            return true;
        }

        if (fullPath.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) ||
            fullPath.EndsWith(".bak", StringComparison.OrdinalIgnoreCase) ||
            fullPath.EndsWith("telemetry.db-wal", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var segment in IgnoredFolderSegments)
        {
            if (fullPath.Contains(segment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void RemoveWatcherLocked(string workspaceId)
    {
        _watchedWorkspaces.TryRemove(workspaceId, out _);
        if (_watchers.TryRemove(workspaceId, out var watcher))
        {
            try
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }
            catch
            {
            }
        }
    }

    private void DisposeAllWatchers()
    {
        foreach (var id in _watchers.Keys.ToArray())
        {
            RemoveWatcherLocked(id);
        }
    }

    public override void Dispose()
    {
        DisposeAllWatchers();
        _syncGate.Dispose();
        base.Dispose();
    }

    private static bool TrySuspendProcess(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4 || pid == Environment.ProcessId) return false;
        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessSuspendResume, false, unchecked((uint)pid));
            return handle != IntPtr.Zero && NtSuspendProcess(handle) == 0;
        }
        catch { return false; }
        finally { if (handle != IntPtr.Zero) CloseHandle(handle); }
    }

    private static void TryResumeProcess(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4 || pid == Environment.ProcessId) return;
        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessSuspendResume, false, unchecked((uint)pid));
            if (handle != IntPtr.Zero) _ = NtResumeProcess(handle);
        }
        catch { }
        finally { if (handle != IntPtr.Zero) CloseHandle(handle); }
    }

    private static void TryKillProcessTree(int pid)
    {
        if (pid <= 4 || pid == Environment.ProcessId) return;
        try
        {
            using var proc = Process.GetProcessById(pid);
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch
        {
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr processHandle);
}
