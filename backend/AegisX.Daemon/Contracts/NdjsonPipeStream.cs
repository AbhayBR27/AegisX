using System.Text;
using System.Text.Json;

namespace AegisX.Daemon.Contracts;

/// <summary>
/// Thread-safe UTF-8 (no BOM) newline-delimited JSON (NDJSON) reader/writer over a pipe or duplex stream.
/// Concurrent writes are serialized via <see cref="SemaphoreSlim"/>, and line length is bounded to prevent unbounded memory growth.
/// </summary>
public sealed class NdjsonPipeStream : IAsyncDisposable, IDisposable
{
    public const int DefaultMaxLineBytes = 4 * 1024 * 1024; // 4 MiB
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] NewlineByte = [(byte)'\n'];

    private readonly Stream _stream;
    private readonly bool _leaveOpen;
    private readonly int _maxLineBytes;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly SemaphoreSlim _readLock = new(1, 1);
    private readonly byte[] _readBuffer = new byte[8192];
    private int _bufferOffset;
    private int _bufferCount;
    private int _disposed;

    public NdjsonPipeStream(
        Stream stream,
        bool leaveOpen = false,
        int maxLineBytes = DefaultMaxLineBytes)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (maxLineBytes < 256)
        {
            throw new ArgumentOutOfRangeException(nameof(maxLineBytes), "Max line size must be at least 256 bytes.");
        }

        _stream = stream;
        _leaveOpen = leaveOpen;
        _maxLineBytes = maxLineBytes;
    }

    public async ValueTask WriteEnvelopeAsync(IpcEnvelope envelope, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        byte[] utf8Json = JsonSerializer.SerializeToUtf8Bytes(envelope, IpcJsonOptions.Default);
        if (utf8Json.Length + 1 > _maxLineBytes)
        {
            throw new InvalidDataException(
                $"Serialized IPC envelope ({utf8Json.Length} bytes) exceeds maximum allowed line size ({_maxLineBytes} bytes).");
        }

        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            await _stream.WriteAsync(utf8Json, ct).ConfigureAwait(false);
            await _stream.WriteAsync(NewlineByte, ct).ConfigureAwait(false);
            await _stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask<IpcEnvelope?> ReadEnvelopeAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _readLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            while (true)
            {
                string? line = await ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    return null;
                }

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                return JsonSerializer.Deserialize<IpcEnvelope>(line, IpcJsonOptions.Default)
                    ?? throw new JsonException("IPC envelope JSON deserialized to null.");
            }
        }
        finally
        {
            _readLock.Release();
        }
    }

    private async ValueTask<string?> ReadLineAsync(CancellationToken ct)
    {
        using var lineBuffer = new MemoryStream();

        while (true)
        {
            if (_bufferOffset < _bufferCount)
            {
                int newlineIndex = Array.IndexOf(_readBuffer, (byte)'\n', _bufferOffset, _bufferCount - _bufferOffset);
                if (newlineIndex >= 0)
                {
                    int segmentLength = newlineIndex - _bufferOffset;
                    EnsureWithinMaxLineSize(lineBuffer.Length + segmentLength);
                    lineBuffer.Write(_readBuffer, _bufferOffset, segmentLength);
                    _bufferOffset = newlineIndex + 1;
                    return DecodeTrimmedLine(lineBuffer);
                }

                int remaining = _bufferCount - _bufferOffset;
                EnsureWithinMaxLineSize(lineBuffer.Length + remaining);
                lineBuffer.Write(_readBuffer, _bufferOffset, remaining);
                _bufferOffset = 0;
                _bufferCount = 0;
            }

            int bytesRead = await _stream.ReadAsync(_readBuffer.AsMemory(0, _readBuffer.Length), ct).ConfigureAwait(false);
            if (bytesRead == 0)
            {
                if (lineBuffer.Length == 0)
                {
                    return null;
                }

                return DecodeTrimmedLine(lineBuffer);
            }

            _bufferOffset = 0;
            _bufferCount = bytesRead;
        }
    }

    private void EnsureWithinMaxLineSize(long nextLength)
    {
        if (nextLength > _maxLineBytes)
        {
            throw new InvalidDataException($"IPC NDJSON line exceeded maximum allowed size of {_maxLineBytes} bytes.");
        }
    }

    private static string DecodeTrimmedLine(MemoryStream lineBuffer)
    {
        if (!lineBuffer.TryGetBuffer(out ArraySegment<byte> segment))
        {
            segment = new ArraySegment<byte>(lineBuffer.ToArray());
        }

        int length = segment.Count;
        if (length > 0 && segment.Array![segment.Offset + length - 1] == (byte)'\r')
        {
            length--;
        }

        return Utf8NoBom.GetString(segment.Array!, segment.Offset, length);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (!_leaveOpen)
        {
            _stream.Dispose();
        }

        _writeLock.Dispose();
        _readLock.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (!_leaveOpen)
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }

        _writeLock.Dispose();
        _readLock.Dispose();
    }
}
