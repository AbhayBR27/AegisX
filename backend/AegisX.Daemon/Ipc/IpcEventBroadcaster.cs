using System.Collections.Concurrent;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Ipc;

public interface IIpcSubscriberRegistry
{
    int SubscriberCount { get; }
    void RegisterSubscriber(string connectionId, NdjsonPipeStream stream);
    void UnregisterSubscriber(string connectionId);
}

public sealed class IpcEventBroadcaster : IIpcEventBroadcaster, IIpcSubscriberRegistry
{
    private static readonly TimeSpan SubscriberWriteTimeout = TimeSpan.FromSeconds(1);

    private readonly ConcurrentDictionary<string, NdjsonPipeStream> _subscribers = new(StringComparer.Ordinal);
    private readonly ILogger<IpcEventBroadcaster> _logger;

    public IpcEventBroadcaster(ILogger<IpcEventBroadcaster> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public int SubscriberCount => _subscribers.Count;

    public void RegisterSubscriber(string connectionId, NdjsonPipeStream stream)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionId);
        ArgumentNullException.ThrowIfNull(stream);

        _subscribers[connectionId] = stream;
        _logger.LogDebug("Registered console subscriber {ConnectionId}. Active subscribers: {Count}.", connectionId, _subscribers.Count);
    }

    public void UnregisterSubscriber(string connectionId)
    {
        if (string.IsNullOrWhiteSpace(connectionId))
        {
            return;
        }

        if (_subscribers.TryRemove(connectionId, out _))
        {
            _logger.LogDebug("Unregistered console subscriber {ConnectionId}. Active subscribers: {Count}.", connectionId, _subscribers.Count);
        }
    }

    public async Task BroadcastAsync<T>(
        string messageType,
        T payload,
        CancellationToken ct = default)
    {
        if (_subscribers.IsEmpty)
        {
            return;
        }

        var envelope = IpcEnvelope.Create(messageType, payload);
        var snapshot = _subscribers.ToArray();

        var tasks = new List<Task>(snapshot.Length);
        foreach (var (connectionId, stream) in snapshot)
        {
            tasks.Add(SendSafeAsync(connectionId, stream, envelope, ct));
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private async Task SendSafeAsync(
        string connectionId,
        NdjsonPipeStream stream,
        IpcEnvelope envelope,
        CancellationToken ct)
    {
        using var writeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        writeTimeoutCts.CancelAfter(SubscriberWriteTimeout);

        try
        {
            await stream.WriteEnvelopeAsync(envelope, writeTimeoutCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            _subscribers.TryRemove(connectionId, out _);
            _logger.LogDebug(ex, "Removed disconnected console subscriber {ConnectionId} during {MessageType} broadcast.", connectionId, envelope.Type);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            _subscribers.TryRemove(connectionId, out _);
            _logger.LogWarning(
                "Timed out writing {MessageType} to stalled console subscriber {ConnectionId} after {TimeoutMs}ms; evicted subscriber.",
                envelope.Type,
                connectionId,
                SubscriberWriteTimeout.TotalMilliseconds);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Caller cancellation; leave subscriber cleanup to connection loop if needed.
        }
    }
}
