using System.Threading.Channels;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Data;

/// <summary>
/// Lock-free bounded <see cref="Channel{T}"/> queue for asynchronous, micro-batched SQLite WAL audit writes.
/// Ensures policy verdict RPCs never stall on disk I/O.
/// </summary>
public sealed class TelemetryAuditChannel : ITelemetryAuditChannel
{
    private readonly Channel<AuditWorkItem> _channel;
    private readonly ITelemetryRepository _telemetryRepository;
    private readonly ILogger<TelemetryAuditChannel> _logger;
    private readonly int _batchSize;
    private readonly TimeSpan _flushInterval;
    private int _pendingCount;

    public readonly record struct AuditWorkItem(
        TelemetryCallRecord? Record,
        TaskCompletionSource? FlushBarrier);

    public TelemetryAuditChannel(
        ITelemetryRepository telemetryRepository,
        IOptions<AegisOptions> options,
        ILogger<TelemetryAuditChannel> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _telemetryRepository = telemetryRepository ?? throw new ArgumentNullException(nameof(telemetryRepository));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var storage = options.Value.Storage;
        int capacity = Math.Clamp(storage.AuditChannelCapacity, 64, 1_000_000);
        _batchSize = Math.Clamp(storage.AuditBatchSize, 1, 2048);
        _flushInterval = TimeSpan.FromMilliseconds(Math.Clamp(storage.AuditFlushIntervalMs, 5, 5000));

        _channel = Channel.CreateBounded<AuditWorkItem>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            SingleWriter = false,
            AllowSynchronousContinuations = false,
            FullMode = BoundedChannelFullMode.Wait
        });
    }

    public int PendingCount => Math.Max(0, Volatile.Read(ref _pendingCount));

    public int BatchSize => _batchSize;

    public TimeSpan FlushInterval => _flushInterval;

    public bool TryEnqueue(TelemetryCallRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (_channel.Writer.TryWrite(new AuditWorkItem(record, null)))
        {
            Interlocked.Increment(ref _pendingCount);
            return true;
        }

        return false;
    }

    public async ValueTask EnqueueAsync(TelemetryCallRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (TryEnqueue(record))
        {
            return;
        }

        await _channel.Writer.WriteAsync(new AuditWorkItem(record, null), ct).ConfigureAwait(false);
        Interlocked.Increment(ref _pendingCount);
    }

    public async Task FlushAsync(CancellationToken ct = default)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await _channel.Writer.WriteAsync(new AuditWorkItem(null, tcs), ct).ConfigureAwait(false);
        await tcs.Task.WaitAsync(ct).ConfigureAwait(false);
    }

    public void Complete()
    {
        _channel.Writer.TryComplete();
    }

    public async Task DrainLoopAsync(CancellationToken stoppingToken)
    {
        var batch = new List<TelemetryCallRecord>(_batchSize);
        var barriers = new List<TaskCompletionSource>();

        while (await _channel.Reader.WaitToReadAsync(stoppingToken).ConfigureAwait(false))
        {
            batch.Clear();
            barriers.Clear();

            while (batch.Count < _batchSize && _channel.Reader.TryRead(out var item))
            {
                if (item.Record is not null)
                {
                    batch.Add(item.Record);
                }

                if (item.FlushBarrier is not null)
                {
                    barriers.Add(item.FlushBarrier);
                }
            }

            if (batch.Count > 0)
            {
                // Coalesce additional queued items inside a tight micro-batch window.
                var deadline = Environment.TickCount64 + (long)_flushInterval.TotalMilliseconds;
                while (batch.Count < _batchSize && barriers.Count == 0 && Environment.TickCount64 < deadline)
                {
                    if (_channel.Reader.TryRead(out var extra))
                    {
                        if (extra.Record is not null)
                        {
                            batch.Add(extra.Record);
                        }

                        if (extra.FlushBarrier is not null)
                        {
                            barriers.Add(extra.FlushBarrier);
                        }
                    }
                    else
                    {
                        break;
                    }
                }

                await PersistBatchSafeAsync(batch, barriers, CancellationToken.None).ConfigureAwait(false);
            }
            else if (barriers.Count > 0)
            {
                ReleaseBarriers(barriers);
            }
        }
    }

    private async Task PersistBatchSafeAsync(
        List<TelemetryCallRecord> batch,
        List<TaskCompletionSource> barriers,
        CancellationToken ct)
    {
        try
        {
            await _telemetryRepository.InsertBatchAsync(batch, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed persisting micro-batch of {Count} telemetry audit records.", batch.Count);
        }
        finally
        {
            Interlocked.Add(ref _pendingCount, -batch.Count);
            ReleaseBarriers(barriers);
        }
    }

    private static void ReleaseBarriers(List<TaskCompletionSource> barriers)
    {
        foreach (var barrier in barriers)
        {
            barrier.TrySetResult();
        }
    }
}
