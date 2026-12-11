using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Workers;

public sealed class ProxyHeartbeatMonitorWorker : BackgroundService
{
    private readonly IActiveProxyRepository _proxyRepository;
    private readonly ISessionApprovalRepository _sessionApprovals;
    private readonly ITelemetryRepository _telemetryRepository;
    private readonly IProxyLifecycleService _proxyLifecycle;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly AegisOptions _options;
    private readonly ILogger<ProxyHeartbeatMonitorWorker> _logger;
    private readonly IAgentDiscoveryService? _discoveryService;

    public ProxyHeartbeatMonitorWorker(
        IActiveProxyRepository proxyRepository,
        ISessionApprovalRepository sessionApprovals,
        ITelemetryRepository telemetryRepository,
        IProxyLifecycleService proxyLifecycle,
        IIpcEventBroadcaster broadcaster,
        IOptions<AegisOptions> options,
        ILogger<ProxyHeartbeatMonitorWorker> logger,
        IAgentDiscoveryService? discoveryService = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _proxyRepository = proxyRepository ?? throw new ArgumentNullException(nameof(proxyRepository));
        _sessionApprovals = sessionApprovals ?? throw new ArgumentNullException(nameof(sessionApprovals));
        _telemetryRepository = telemetryRepository ?? throw new ArgumentNullException(nameof(telemetryRepository));
        _proxyLifecycle = proxyLifecycle ?? throw new ArgumentNullException(nameof(proxyLifecycle));
        _broadcaster = broadcaster ?? throw new ArgumentNullException(nameof(broadcaster));
        _options = options.Value;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _discoveryService = discoveryService;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.ProcessSupervisor.HeartbeatIntervalSeconds));
        using var timer = new PeriodicTimer(interval);

        _logger.LogInformation(
            "ProxyHeartbeatMonitorWorker started (Interval={IntervalSec}s, Timeout={TimeoutSec}s, RetentionDays={RetentionDays}).",
            _options.ProcessSupervisor.HeartbeatIntervalSeconds,
            _options.ProcessSupervisor.HeartbeatTimeoutSeconds,
            _options.Storage.TelemetryRetentionDays);

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await RunMaintenancePassAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }

    public async Task RunMaintenancePassAsync(CancellationToken ct = default)
    {
        try
        {
            var now = DateTimeOffset.UtcNow;
            var staleCutoff = now.AddSeconds(-Math.Max(1, _options.ProcessSupervisor.HeartbeatTimeoutSeconds));
            int prunedProxies = await _proxyRepository.PruneStaleAsync(staleCutoff, ct).ConfigureAwait(false);

            if (prunedProxies > 0)
            {
                _logger.LogInformation("Pruned {Count} stale proxy entries older than {Cutoff}.", prunedProxies, staleCutoff);
                var active = await _proxyLifecycle.ListActiveProxiesAsync(ct).ConfigureAwait(false);
                await _broadcaster.BroadcastAsync(IpcMessageTypes.ProxyUpdated, new ProxyListEvent(active), ct).ConfigureAwait(false);
                if (_discoveryService is not null)
                {
                    await _discoveryService.RefreshGuardedStateAsync(ct).ConfigureAwait(false);
                }
            }

            int purgedApprovals = await _sessionApprovals.PurgeExpiredAsync(now, ct).ConfigureAwait(false);
            if (purgedApprovals > 0)
            {
                _logger.LogDebug("Purged {Count} expired session approvals.", purgedApprovals);
            }

            var retentionCutoff = now.AddDays(-Math.Max(1, _options.Storage.TelemetryRetentionDays));
            int prunedTelemetry = await _telemetryRepository.PruneOlderThanAsync(retentionCutoff, ct).ConfigureAwait(false);
            if (prunedTelemetry > 0)
            {
                _logger.LogInformation("Pruned {Count} telemetry records older than {Cutoff}.", prunedTelemetry, retentionCutoff);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during ProxyHeartbeatMonitorWorker maintenance pass.");
        }
    }
}
