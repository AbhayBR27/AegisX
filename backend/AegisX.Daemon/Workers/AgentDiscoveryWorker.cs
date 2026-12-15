using System.Collections.Concurrent;
using System.Threading.Channels;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Workers;

public sealed class AgentDiscoveryWorker : BackgroundService
{
    private static readonly TimeSpan IdleScanInterval = TimeSpan.FromMilliseconds(150);
    private static readonly TimeSpan ActiveGuardScanInterval = TimeSpan.FromMilliseconds(35);
    private static readonly TimeSpan SpawnCoalesceWindow = TimeSpan.FromMilliseconds(40);

    private sealed class PendingSpawnEntry
    {
        public PendingSpawnEntry(DetectedAgentDto agent)
        {
            Agent = agent;
        }

        public DetectedAgentDto Agent { get; set; }
        public CancellationTokenSource Cts { get; } = new();
    }

    private readonly IAgentDiscoveryService _discoveryService;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly DesktopAppTaskTracker? _taskTracker;
    private readonly ICliExecutionGuardService? _cliExecutionGuard;
    private readonly ILogger<AgentDiscoveryWorker> _logger;
    private readonly ConcurrentDictionary<int, PendingSpawnEntry> _pendingSpawns = new();
    private readonly Channel<(string MessageType, object Payload)> _deltaQueue =
        Channel.CreateUnbounded<(string, object)>(new UnboundedChannelOptions { SingleReader = true });
    private readonly SemaphoreSlim _wakeSignal = new(0, 1);

    private int _subscribed;
    private volatile bool _shuttingDown;

    public void StopForShutdown()
    {
        _shuttingDown = true;
        CancelAllPendingSpawns();
        try
        {
            if (_wakeSignal.CurrentCount == 0)
            {
                _wakeSignal.Release();
            }
        }
        catch
        {
        }
    }

    public AgentDiscoveryWorker(
        IAgentDiscoveryService discoveryService,
        IIpcEventBroadcaster broadcaster,
        ILogger<AgentDiscoveryWorker> logger,
        DesktopAppTaskTracker? taskTracker = null,
        ICliExecutionGuardService? cliExecutionGuard = null)
    {
        _discoveryService = discoveryService ?? throw new ArgumentNullException(nameof(discoveryService));
        _broadcaster = broadcaster ?? throw new ArgumentNullException(nameof(broadcaster));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _taskTracker = taskTracker;
        _cliExecutionGuard = cliExecutionGuard;
        EnsureSubscribed();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        EnsureSubscribed();
        _logger.LogInformation(
            "AgentDiscoveryWorker started (IdleScanInterval={IdleMs}ms, ActiveGuardScanInterval={ActiveMs}ms, SpawnCoalesce={CoalesceMs}ms).",
            IdleScanInterval.TotalMilliseconds,
            ActiveGuardScanInterval.TotalMilliseconds,
            SpawnCoalesceWindow.TotalMilliseconds);

        var pumpTask = PumpDeltaEventsAsync(stoppingToken);

        await RunDiscoveryPassAsync(stoppingToken).ConfigureAwait(false);

        try
        {
            while (!stoppingToken.IsCancellationRequested && !_shuttingDown)
            {
                var interval = _cliExecutionGuard?.CurrentMode is CliExecutionMode.AskUser or CliExecutionMode.Block
                    ? ActiveGuardScanInterval
                    : IdleScanInterval;
                await _wakeSignal.WaitAsync(interval, stoppingToken).ConfigureAwait(false);
                if (_shuttingDown)
                {
                    break;
                }
                await RunDiscoveryPassAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        finally
        {
            CancelAllPendingSpawns();
            _deltaQueue.Writer.TryComplete();
            try { await pumpTask.ConfigureAwait(false); } catch { }
            Unsubscribe();
        }
    }

    public async Task RunDiscoveryPassAsync(CancellationToken ct = default)
    {
        if (_shuttingDown)
        {
            return;
        }

        try
        {
            var snapshot = await _discoveryService.ScanAsync(ct).ConfigureAwait(false);
            if (_shuttingDown)
            {
                return;
            }

            if (_cliExecutionGuard is not null)
            {
                await _cliExecutionGuard.EvaluateDiscoveredAgentsAsync(snapshot.Agents, ct).ConfigureAwait(false);
            }
            if (!_shuttingDown)
            {
                await DrainDeltaQueueAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Non-fatal error during AgentDiscoveryWorker scan pass.");
        }
    }

    private async Task PumpDeltaEventsAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var (messageType, payload) in _deltaQueue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                await BroadcastDeltaSafeAsync(messageType, payload, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private async Task DrainDeltaQueueAsync(CancellationToken ct)
    {
        while (_deltaQueue.Reader.TryRead(out var item))
        {
            await BroadcastDeltaSafeAsync(item.MessageType, item.Payload, ct).ConfigureAwait(false);
        }
    }

    private async Task BroadcastDeltaSafeAsync(string messageType, object payload, CancellationToken ct)
    {
        try
        {
            switch (messageType)
            {
                case IpcMessageTypes.AgentStarted:
                    await _broadcaster.BroadcastAsync(IpcMessageTypes.AgentStarted, (DetectedAgentDeltaEvent)payload, ct).ConfigureAwait(false);
                    break;
                case IpcMessageTypes.AgentUpdated:
                    await _broadcaster.BroadcastAsync(IpcMessageTypes.AgentUpdated, (DetectedAgentDeltaEvent)payload, ct).ConfigureAwait(false);
                    break;
                case IpcMessageTypes.AgentExited:
                    await _broadcaster.BroadcastAsync(IpcMessageTypes.AgentExited, (AgentExitedEvent)payload, ct).ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Error broadcasting incremental discovery event {MessageType}.", messageType);
        }
    }

    private void EnsureSubscribed()
    {
        if (Interlocked.Exchange(ref _subscribed, 1) != 0)
        {
            return;
        }

        _discoveryService.AgentStarted += OnAgentStarted;
        _discoveryService.AgentUpdated += OnAgentUpdated;
        _discoveryService.AgentExited += OnAgentExited;
        if (_taskTracker is not null)
        {
            _taskTracker.TaskStateChanged += OnDesktopTaskStateChanged;
        }
        if (_cliExecutionGuard is not null)
        {
            _cliExecutionGuard.ModeChanged += OnGuardModeChanged;
        }
    }

    private void OnGuardModeChanged(CliExecutionMode _) => OnDesktopTaskStateChanged();

    private void OnDesktopTaskStateChanged()
    {
        try
        {
            if (_wakeSignal.CurrentCount == 0)
            {
                _wakeSignal.Release();
            }
        }
        catch
        {
        }
    }

    private void Unsubscribe()
    {
        if (Interlocked.Exchange(ref _subscribed, 0) == 0)
        {
            return;
        }

        _discoveryService.AgentStarted -= OnAgentStarted;
        _discoveryService.AgentUpdated -= OnAgentUpdated;
        _discoveryService.AgentExited -= OnAgentExited;
        if (_taskTracker is not null)
        {
            _taskTracker.TaskStateChanged -= OnDesktopTaskStateChanged;
        }
        if (_cliExecutionGuard is not null)
        {
            _cliExecutionGuard.ModeChanged -= OnGuardModeChanged;
        }
    }

    private void OnAgentStarted(DetectedAgentDto agent)
    {
        if (_cliExecutionGuard?.IsBlockedPid(agent.Pid) == true)
        {
            return;
        }
        var entry = new PendingSpawnEntry(agent);
        if (_pendingSpawns.TryGetValue(agent.Pid, out var previous))
        {
            try { previous.Cts.Cancel(); previous.Cts.Dispose(); } catch { }
        }

        _pendingSpawns[agent.Pid] = entry;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(SpawnCoalesceWindow, entry.Cts.Token).ConfigureAwait(false);
                if (_pendingSpawns.TryRemove(new KeyValuePair<int, PendingSpawnEntry>(agent.Pid, entry)))
                {
                    _deltaQueue.Writer.TryWrite((IpcMessageTypes.AgentStarted, new DetectedAgentDeltaEvent(entry.Agent)));
                    entry.Cts.Dispose();
                }
            }
            catch (OperationCanceledException)
            {
            }
        });
    }

    private void OnAgentUpdated(DetectedAgentDto agent)
    {
        // Fold updates occurring inside the 40 ms spawn-coalescing window into the pending agent.started event.
        if (_pendingSpawns.TryGetValue(agent.Pid, out var pending))
        {
            pending.Agent = agent;
            return;
        }

        _deltaQueue.Writer.TryWrite((IpcMessageTypes.AgentUpdated, new DetectedAgentDeltaEvent(agent)));
    }

    private void OnAgentExited(AgentExitedEvent evt)
    {
        if (_pendingSpawns.TryRemove(evt.Pid, out var pending))
        {
            try { pending.Cts.Cancel(); pending.Cts.Dispose(); } catch { }
            // Process started and exited inside the 40ms coalesce window; emit exited cleanly without orphaned row.
        }

        _deltaQueue.Writer.TryWrite((IpcMessageTypes.AgentExited, evt));
    }

    private void CancelAllPendingSpawns()
    {
        foreach (var pid in _pendingSpawns.Keys)
        {
            if (_pendingSpawns.TryRemove(pid, out var entry))
            {
                try { entry.Cts.Cancel(); entry.Cts.Dispose(); } catch { }
            }
        }
    }

    public override void Dispose()
    {
        Unsubscribe();
        CancelAllPendingSpawns();
        _deltaQueue.Writer.TryComplete();
        base.Dispose();
    }
}
