using System.Collections.Frozen;
using System.Collections.Immutable;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

/// <summary>
/// Maintains an immutable <see cref="FrozenDictionary{TKey, TValue}"/> rule snapshot swapped atomically
/// so hot-path policy lookups complete via <see cref="Volatile.Read{T}(ref T)"/> with zero disk I/O.
/// Automatically falls back to Deny-All if guardrail vault integrity fails.
/// </summary>
public sealed class RuleSnapshotCache : IRuleSnapshotCache
{
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly ILogger<RuleSnapshotCache> _logger;
    private readonly object _reloadSync = new();

    private RuleCacheSnapshot _snapshot = new(
        Version: 0,
        IsTamperedDenyAll: false,
        IntegrityError: null,
        LoadedAtUtc: DateTimeOffset.UtcNow,
        Workspaces: ImmutableArray<ProjectWorkspace>.Empty,
        WorkspacesById: FrozenDictionary<string, ProjectWorkspace>.Empty,
        AgentsById: FrozenDictionary<string, CompiledAgentRuleEntry>.Empty,
        WorkspacesByCanonicalPath: FrozenDictionary<string, ProjectWorkspace>.Empty);

    private long _version;

    public RuleSnapshotCache(
        IWorkspaceGuardrailStore guardrailStore,
        ILogger<RuleSnapshotCache> logger)
    {
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public RuleCacheSnapshot Current => Volatile.Read(ref _snapshot);

    public RuleCacheSnapshot ReloadFromStore()
    {
        lock (_reloadSync)
        {
            long nextVersion = Interlocked.Increment(ref _version);

            string? integrityError = null;
            if (_guardrailStore.IsTamperedDenyAll || !_guardrailStore.VerifyIntegrity(out integrityError))
            {
                var reason = integrityError ?? _guardrailStore.IntegrityError ?? "Guardrail vault integrity verification failed.";
                var denyAll = RuleCacheSnapshot.EmptyDenyAll(reason, nextVersion);
                Volatile.Write(ref _snapshot, denyAll);
                _logger.LogCritical("Entering DENY-ALL fallback mode: {Reason}", reason);
                return denyAll;
            }

            var workspaces = _guardrailStore.LoadAllWorkspaces();
            if (_guardrailStore.IsTamperedDenyAll)
            {
                var reason = _guardrailStore.IntegrityError ?? "Guardrail vault integrity verification failed during load.";
                var denyAll = RuleCacheSnapshot.EmptyDenyAll(reason, nextVersion);
                Volatile.Write(ref _snapshot, denyAll);
                _logger.LogCritical("Entering DENY-ALL fallback mode: {Reason}", reason);
                return denyAll;
            }

            WorkspacePathHierarchy.ApplyHierarchyMetadata(workspaces);

            var workspacesById = workspaces.ToFrozenDictionary(w => w.Id, StringComparer.OrdinalIgnoreCase);
            var workspacesByPath = new Dictionary<string, ProjectWorkspace>(StringComparer.OrdinalIgnoreCase);
            var agentEntries = new Dictionary<string, CompiledAgentRuleEntry>(StringComparer.OrdinalIgnoreCase);

            foreach (var ws in workspaces)
            {
                if (!string.IsNullOrWhiteSpace(ws.Path))
                {
                    var normalizedPath = PolicyEngine.NormalizeWindowsPath(ws.Path);
                    if (!string.IsNullOrWhiteSpace(normalizedPath))
                    {
                        workspacesByPath.TryAdd(normalizedPath, ws);
                    }
                }

                foreach (var agent in ws.Agents)
                {
                    if (agentEntries.ContainsKey(agent.Id))
                    {
                        continue;
                    }

                    var perms = new Dictionary<string, ToolPermission>(StringComparer.OrdinalIgnoreCase);
                    foreach (var perm in agent.Permissions)
                    {
                        if (string.IsNullOrWhiteSpace(perm.Tool))
                        {
                            continue;
                        }

                        var rawKey = perm.Tool.Trim();
                        perms.TryAdd(rawKey, perm);

                        var canonicalKey = ToolActionMapper.NormalizeTool(rawKey);
                        if (!string.IsNullOrWhiteSpace(canonicalKey))
                        {
                            perms.TryAdd(canonicalKey, perm);
                        }
                    }

                    agentEntries[agent.Id] = new CompiledAgentRuleEntry(
                        Workspace: ws,
                        Agent: agent,
                        PermissionsByTool: perms.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
                        PathJailPatterns: [.. agent.PathJailPatterns],
                        ShellRegexPatterns: [.. agent.ShellRegexPatterns]);
                }
            }

            var next = new RuleCacheSnapshot(
                Version: nextVersion,
                IsTamperedDenyAll: false,
                IntegrityError: null,
                LoadedAtUtc: DateTimeOffset.UtcNow,
                Workspaces: [.. workspaces],
                WorkspacesById: workspacesById,
                AgentsById: agentEntries.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
                WorkspacesByCanonicalPath: workspacesByPath.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase));

            Volatile.Write(ref _snapshot, next);
            return next;
        }
    }

    public void MarkTamperedDenyAll(string reason)
    {
        lock (_reloadSync)
        {
            long nextVersion = Interlocked.Increment(ref _version);
            var denyAll = RuleCacheSnapshot.EmptyDenyAll(
                string.IsNullOrWhiteSpace(reason) ? "Guardrail store integrity check failed." : reason,
                nextVersion);
            Volatile.Write(ref _snapshot, denyAll);
            _logger.LogCritical("Guardrail cache forced into DENY-ALL mode: {Reason}", denyAll.IntegrityError);
        }
    }
}
