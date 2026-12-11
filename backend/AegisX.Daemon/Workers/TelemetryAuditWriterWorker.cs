using AegisX.Daemon.Data;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Workers;

public sealed class TelemetryAuditWriterWorker : BackgroundService
{
    private readonly TelemetryAuditChannel _auditChannel;
    private readonly ILogger<TelemetryAuditWriterWorker> _logger;

    public TelemetryAuditWriterWorker(
        TelemetryAuditChannel auditChannel,
        ILogger<TelemetryAuditWriterWorker> logger)
    {
        _auditChannel = auditChannel ?? throw new ArgumentNullException(nameof(auditChannel));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "TelemetryAuditWriterWorker started (BatchSize={BatchSize}, FlushIntervalMs={FlushMs}).",
            _auditChannel.BatchSize,
            (int)_auditChannel.FlushInterval.TotalMilliseconds);

        try
        {
            await _auditChannel.DrainLoopAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected on host shutdown; drain remaining queued records below.
        }
        finally
        {
            _auditChannel.Complete();
            try
            {
                await _auditChannel.DrainLoopAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error draining remaining telemetry records during worker shutdown.");
            }
        }
    }
}
