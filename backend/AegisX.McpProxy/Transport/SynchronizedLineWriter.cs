namespace AegisX.McpProxy.Transport;

/// <summary>
/// Serializes line-oriented writes to a <see cref="TextWriter"/> so concurrent callers
/// (such as downstream stdout forwarding and proxy-generated JSON-RPC error responses)
/// never interleave mid-line.
/// </summary>
public sealed class SynchronizedLineWriter : IDisposable
{
    private readonly TextWriter _writer;
    private readonly SemaphoreSlim _lock;
    private readonly bool _ownsLock;
    private int _disposed;

    public SynchronizedLineWriter(TextWriter writer, SemaphoreSlim? sharedLock = null)
    {
        _writer = writer ?? throw new ArgumentNullException(nameof(writer));
        _ownsLock = sharedLock is null;
        _lock = sharedLock ?? new SemaphoreSlim(1, 1);
    }

    public async Task WriteLineAsync(string line, CancellationToken ct = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            await _writer.WriteAsync(string.Concat(line, "\n")).ConfigureAwait(false);
            await _writer.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownsLock)
        {
            _lock.Dispose();
        }
    }
}
