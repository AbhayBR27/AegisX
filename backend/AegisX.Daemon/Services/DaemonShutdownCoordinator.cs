using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

/// <summary>
/// Coordinates idempotent clean daemon teardown: cancels and drains any pending coalesced
/// workspace ACL syncs, removes all <c>NT AUTHORITY\RESTRICTED</c> (<c>S-1-5-12</c>) NTFS
/// ACEs across registered workspaces while leaving persisted <c>IsGuardAttached</c> intact,
/// and writes the DPAPI-protected <c>daemon.clean-exit</c> marker.
/// </summary>
public sealed class DaemonShutdownCoordinator
{
    private readonly IWorkspacePolicyService _workspacePolicy;
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly IRuleSnapshotCache? _ruleCache;
    private readonly IWorkspaceOsGuard? _osGuard;
    private readonly ILogger<DaemonShutdownCoordinator> _logger;
    private readonly string? _stateDirectoryOverride;

    private int _teardownStarted;
    private Task? _teardownTask;
    private readonly object _gate = new();

    public DaemonShutdownCoordinator(
        IWorkspacePolicyService workspacePolicy,
        IWorkspaceGuardrailStore guardrailStore,
        ILogger<DaemonShutdownCoordinator> logger,
        IRuleSnapshotCache? ruleCache = null,
        IWorkspaceOsGuard? osGuard = null,
        string? stateDirectoryOverride = null)
    {
        _workspacePolicy = workspacePolicy ?? throw new ArgumentNullException(nameof(workspacePolicy));
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _ruleCache = ruleCache;
        _osGuard = osGuard;
        _stateDirectoryOverride = stateDirectoryOverride;
    }

    public Task ExecuteCleanShutdownAsync()
    {
        lock (_gate)
        {
            if (_teardownTask is not null)
            {
                return _teardownTask;
            }

            _teardownTask = RunCleanShutdownCoreAsync();
            return _teardownTask;
        }
    }

    private async Task RunCleanShutdownCoreAsync()
    {
        if (Interlocked.Exchange(ref _teardownStarted, 1) != 0)
        {
            return;
        }

        try
        {
            using var drainCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await _workspacePolicy.CancelAndDrainPendingWorkspaceSyncsAsync(drainCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error draining pending workspace syncs during clean shutdown.");
        }

        IReadOnlyCollection<ProjectWorkspace> workspaces = Array.Empty<ProjectWorkspace>();
        try
        {
            workspaces = _guardrailStore.LoadAllWorkspaces();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Falling back to RuleSnapshotCache during clean shutdown workspace enumeration.");
        }

        if (workspaces.Count == 0 && _ruleCache is not null)
        {
            var cached = _ruleCache.Current.Workspaces;
            if (!cached.IsDefaultOrEmpty)
            {
                workspaces = cached;
            }
        }

        if (_osGuard is not null && workspaces.Count > 0)
        {
            try
            {
                using var clearCts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                await _osGuard.ClearAllWorkspacesAsync(workspaces, clearCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed clearing NTFS S-1-5-12 ACEs during clean shutdown.");
            }
        }

        try
        {
            DaemonCleanExitState.WriteCleanExitMarker(_stateDirectoryOverride);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed writing daemon clean-exit marker.");
        }
    }
}
