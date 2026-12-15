using System.Collections.Concurrent;
using System.IO.Pipes;
using AegisX.Daemon.Contracts;
using AegisX.McpProxy.Configuration;
using AegisX.McpProxy.Transport;
using AegisX.Services;

namespace AegisX.McpProxy.Ipc;

public sealed class DaemonPipeClient : IDaemonIpcClient
{
    private readonly string _agentId;
    private readonly string? _workspacePath;
    private readonly McpProxyOptions _options;
    private readonly SynchronizedLineWriter? _stderrWriter;
    private readonly string? _commandLine;
    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private readonly ConcurrentDictionary<string, PendingRequest> _pendingRequests = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _disposeCts = new();

    private PipeConnection? _connection;
    private Task? _heartbeatTask;
    private int _disposed;

    public DaemonPipeClient(
        string agentId,
        string? workspacePath,
        McpProxyOptions options,
        SynchronizedLineWriter? stderrWriter = null,
        string? commandLine = null)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            throw new ArgumentException("AgentId must not be empty.", nameof(agentId));
        }

        _agentId = agentId;
        _workspacePath = workspacePath;
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _stderrWriter = stderrWriter;
        _commandLine = commandLine;
    }

    public bool IsConnected => Volatile.Read(ref _connection) is { IsActive: true };

    public string? ProxyId => Volatile.Read(ref _connection)?.ProxyId;

    public Task<bool> ConnectAndRegisterAsync(CancellationToken ct = default) =>
        ConnectAndRegisterInternalAsync(_options.ConnectTimeoutMs, ct);

    private async Task<bool> ConnectAndRegisterInternalAsync(int connectTimeoutMs, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _connectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            var existing = Volatile.Read(ref _connection);
            if (existing is { IsActive: true })
            {
                return true;
            }

            if (existing is not null)
            {
                await CloseConnectionAsync(existing).ConfigureAwait(false);
            }

            var resolvedEndpoint = _options.ResolvePipeEndpoint();
            if (DaemonCleanExitState.IsCleanExitPassThroughActive(resolvedEndpoint))
            {
                return false;
            }

            string pipeName = PipeEndpointHelper.ExtractPipeName(resolvedEndpoint);
            var pipe = new NamedPipeClientStream(
                ".",
                pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
                timeoutCts.CancelAfter(connectTimeoutMs);
                await pipe.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or TimeoutException or UnauthorizedAccessException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                if (!ct.IsCancellationRequested && !_disposeCts.IsCancellationRequested)
                {
                    await LogStderrAsync($"AegisX.McpProxy: Unable to connect to daemon pipe '{resolvedEndpoint}': {ex.Message}")
                        .ConfigureAwait(false);
                }
                return false;
            }

            var ndjson = new NdjsonPipeStream(pipe, leaveOpen: false);
            var conn = new PipeConnection(ndjson, _disposeCts.Token);
            Volatile.Write(ref _connection, conn);
            conn.ReaderTask = Task.Run(() => ReadLoopAsync(conn), CancellationToken.None);

            try
            {
                using var regTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
                regTimeoutCts.CancelAfter(_options.ConnectTimeoutMs);

                var regEnvelope = IpcEnvelope.Create(
                    IpcMessageTypes.ProxyRegister,
                    new ProxyRegisterRequest(
                        AgentId: _agentId,
                        WorkspacePath: _workspacePath,
                        Pid: Environment.ProcessId,
                        CommandLine: _commandLine,
                        ParentPid: TryGetCurrentParentPidSafe()));

                var reply = await SendAndWaitAsync(conn, regEnvelope, regTimeoutCts.Token).ConfigureAwait(false);
                var regResponse = reply.DeserializePayload<ProxyRegisterResponse>();
                if (regResponse is null || !string.Equals(reply.Type, IpcMessageTypes.ProxyRegistered, StringComparison.Ordinal))
                {
                    await LogStderrAsync($"AegisX.McpProxy: Unexpected proxy.register response type '{reply.Type}'.")
                        .ConfigureAwait(false);
                    await CloseConnectionAsync(conn).ConfigureAwait(false);
                    return false;
                }

                if (regResponse.Ok && !string.IsNullOrWhiteSpace(regResponse.ProxyId))
                {
                    conn.ProxyId = regResponse.ProxyId;
                }
                else
                {
                    await LogStderrAsync($"AegisX.McpProxy: Daemon rejected proxy registration for '{_agentId}': {regResponse.Error ?? "Unknown error"}")
                        .ConfigureAwait(false);
                }

                EnsureHeartbeatLoopStarted();
                return true;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && !_disposeCts.IsCancellationRequested)
            {
                await LogStderrAsync($"AegisX.McpProxy: Failed during proxy registration: {ex.Message}")
                    .ConfigureAwait(false);
                await CloseConnectionAsync(conn).ConfigureAwait(false);
                return false;
            }
        }
        finally
        {
            _connectLock.Release();
        }
    }

    public async Task<ToolDecisionResponse> EvaluateToolAsync(
        string callId,
        string toolName,
        string argumentsJson,
        string? argumentsSummary = null,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var conn = Volatile.Read(ref _connection);
        if (conn is not { IsActive: true })
        {
            bool reconnected = await ConnectAndRegisterAsync(ct).ConfigureAwait(false);
            conn = Volatile.Read(ref _connection);
            if (!reconnected || conn is not { IsActive: true })
            {
                throw new DaemonUnavailableException("Daemon unavailable.");
            }
        }

        var request = new ToolEvaluateRequest(
            CallId: callId,
            AgentId: _agentId,
            Tool: toolName,
            ArgumentsJson: argumentsJson,
            ArgumentsSummary: argumentsSummary,
            WorkspacePath: _workspacePath);

        var envelope = IpcEnvelope.Create(IpcMessageTypes.ToolEvaluate, request);

        // Intentionally await daemon response without a short client-side timeout so Ask approvals can block up to daemon timeout.
        IpcEnvelope reply;
        try
        {
            reply = await SendAndWaitAsync(conn, envelope, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not DaemonUnavailableException)
        {
            throw new DaemonUnavailableException($"Daemon pipe failed during tool evaluation: {ex.Message}", ex);
        }

        if (!string.Equals(reply.Type, IpcMessageTypes.ToolDecision, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Expected '{IpcMessageTypes.ToolDecision}' response, got '{reply.Type}'.");
        }

        return reply.DeserializePayload<ToolDecisionResponse>()
            ?? throw new InvalidDataException("Daemon returned an empty ToolDecisionResponse payload.");
    }

    public async Task UnregisterAsync(CancellationToken ct = default)
    {
        var conn = Volatile.Read(ref _connection);
        if (conn is not { IsActive: true } || string.IsNullOrWhiteSpace(conn.ProxyId))
        {
            return;
        }

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(Math.Min(1000, _options.ConnectTimeoutMs));

            var envelope = IpcEnvelope.Create(
                IpcMessageTypes.ProxyUnregister,
                new ProxyUnregisterRequest(conn.ProxyId, Environment.ProcessId));

            await SendAndWaitAsync(conn, envelope, timeoutCts.Token).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort unregister on shutdown.
        }
    }

    private async Task<IpcEnvelope> SendAndWaitAsync(
        PipeConnection conn,
        IpcEnvelope envelope,
        CancellationToken ct)
    {
        if (!conn.IsActive)
        {
            throw new DaemonUnavailableException("Daemon pipe is disconnected.");
        }

        var tcs = new TaskCompletionSource<IpcEnvelope>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = new PendingRequest(conn, tcs);
        if (!_pendingRequests.TryAdd(envelope.Id, pending))
        {
            throw new InvalidOperationException($"Duplicate IPC request id '{envelope.Id}'.");
        }

        try
        {
            await conn.Stream.WriteEnvelopeAsync(envelope, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _pendingRequests.TryRemove(envelope.Id, out _);
            await CloseConnectionAsync(conn).ConfigureAwait(false);
            if (ex is OperationCanceledException && ct.IsCancellationRequested)
            {
                throw;
            }
            throw new DaemonUnavailableException($"Failed to write to daemon pipe: {ex.Message}", ex);
        }

        using var reg = ct.Register(static state =>
        {
            if (state is Tuple<ConcurrentDictionary<string, PendingRequest>, string, CancellationToken> ctx &&
                ctx.Item1.TryRemove(ctx.Item2, out var req))
            {
                req.Tcs.TrySetCanceled(ctx.Item3);
            }
        }, Tuple.Create(_pendingRequests, envelope.Id, ct));

        return await tcs.Task.ConfigureAwait(false);
    }

    private async Task ReadLoopAsync(PipeConnection conn)
    {
        conn.ReaderThreadId = Environment.CurrentManagedThreadId;
        try
        {
            while (!conn.Cts.IsCancellationRequested)
            {
                var envelope = await conn.Stream.ReadEnvelopeAsync(conn.Cts.Token).ConfigureAwait(false);
                if (envelope is null)
                {
                    break;
                }

                if (_pendingRequests.TryRemove(envelope.Id, out var pending))
                {
                    pending.Tcs.TrySetResult(envelope);
                }
            }
        }
        catch (OperationCanceledException) when (conn.Cts.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException)
        {
            if (!_disposeCts.IsCancellationRequested)
            {
                await LogStderrAsync($"AegisX.McpProxy: Daemon pipe read error: {ex.Message}").ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            if (!_disposeCts.IsCancellationRequested)
            {
                await LogStderrAsync($"AegisX.McpProxy: Unexpected daemon pipe error: {ex.Message}").ConfigureAwait(false);
            }
        }
        finally
        {
            conn.MarkInactive();
            FailPendingRequestsForConnection(conn, new DaemonUnavailableException("Daemon pipe disconnected."));
            if (ReferenceEquals(Volatile.Read(ref _connection), conn))
            {
                Interlocked.CompareExchange(ref _connection, null, conn);
            }
        }
    }

    private void EnsureHeartbeatLoopStarted()
    {
        if (Volatile.Read(ref _heartbeatTask) is not null)
        {
            return;
        }

        var task = Task.Run(() => HeartbeatLoopAsync(_disposeCts.Token), CancellationToken.None);
        if (Interlocked.CompareExchange(ref _heartbeatTask, task, null) is not null)
        {
            // Another thread already started the loop; the duplicate will observe or exit cleanly.
        }
    }

    private async Task HeartbeatLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(_options.HeartbeatIntervalMs));
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                var conn = Volatile.Read(ref _connection);
                if (conn is not { IsActive: true })
                {
                    await ConnectAndRegisterInternalAsync(Math.Min(250, _options.ConnectTimeoutMs), ct)
                        .ConfigureAwait(false);
                    continue;
                }

                if (string.IsNullOrWhiteSpace(conn.ProxyId))
                {
                    continue;
                }

                try
                {
                    using var hbCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    hbCts.CancelAfter(_options.ConnectTimeoutMs);

                    var envelope = IpcEnvelope.Create(
                        IpcMessageTypes.ProxyHeartbeat,
                        new ProxyHeartbeatRequest(conn.ProxyId, Environment.ProcessId));

                    await SendAndWaitAsync(conn, envelope, hbCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    await LogStderrAsync($"AegisX.McpProxy: Heartbeat failed: {ex.Message}").ConfigureAwait(false);
                    await CloseConnectionAsync(conn).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private void FailPendingRequestsForConnection(PipeConnection conn, Exception exception)
    {
        foreach (var kvp in _pendingRequests)
        {
            if (ReferenceEquals(kvp.Value.Connection, conn) &&
                _pendingRequests.TryRemove(kvp.Key, out var removed))
            {
                removed.Tcs.TrySetException(exception);
            }
        }
    }

    private async Task CloseConnectionAsync(PipeConnection conn)
    {
        conn.MarkInactive();
        try
        {
            conn.Cts.Cancel();
        }
        catch
        {
        }

        FailPendingRequestsForConnection(conn, new DaemonUnavailableException("Daemon pipe disconnected."));

        if (ReferenceEquals(Volatile.Read(ref _connection), conn))
        {
            Interlocked.CompareExchange(ref _connection, null, conn);
        }

        try
        {
            await conn.Stream.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }

        if (conn.ReaderTask is not null && Environment.CurrentManagedThreadId != conn.ReaderThreadId)
        {
            try
            {
                await conn.ReaderTask.WaitAsync(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        conn.Cts.Dispose();
    }

    private async Task LogStderrAsync(string message)
    {
        if (_stderrWriter is not null)
        {
            try
            {
                await _stderrWriter.WriteLineAsync(message, CancellationToken.None).ConfigureAwait(false);
                return;
            }
            catch
            {
            }
        }

        try
        {
            await Console.Error.WriteLineAsync(message).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await UnregisterAsync(CancellationToken.None).ConfigureAwait(false);

        try
        {
            _disposeCts.Cancel();
        }
        catch
        {
        }

        var conn = Volatile.Read(ref _connection);
        if (conn is not null)
        {
            await CloseConnectionAsync(conn).ConfigureAwait(false);
        }

        var hbTask = Volatile.Read(ref _heartbeatTask);
        if (hbTask is not null)
        {
            try
            {
                await hbTask.WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        _disposeCts.Dispose();
        _connectLock.Dispose();
    }

    private static int? TryGetCurrentParentPidSafe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            var pbi = default(ProcessBasicInformation);
            int status = NtQueryInformationProcess(
                System.Diagnostics.Process.GetCurrentProcess().Handle,
                0,
                ref pbi,
                System.Runtime.InteropServices.Marshal.SizeOf<ProcessBasicInformation>(),
                out _);
            if (status == 0)
            {
                long ppid = pbi.InheritedFromUniqueProcessId.ToInt64();
                if (ppid > 0 && ppid <= int.MaxValue)
                {
                    return (int)ppid;
                }
            }
        }
        catch
        {
        }

        return null;
    }

    [System.Runtime.InteropServices.DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        ref ProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    private sealed class PipeConnection
    {
        private int _active = 1;

        public PipeConnection(NdjsonPipeStream stream, CancellationToken parentToken)
        {
            Stream = stream;
            Cts = CancellationTokenSource.CreateLinkedTokenSource(parentToken);
        }

        public NdjsonPipeStream Stream { get; }
        public CancellationTokenSource Cts { get; }
        public string? ProxyId { get; set; }
        public Task? ReaderTask { get; set; }
        public int ReaderThreadId { get; set; }
        public bool IsActive => Volatile.Read(ref _active) != 0;

        public void MarkInactive() => Interlocked.Exchange(ref _active, 0);
    }

    private sealed record PendingRequest(PipeConnection Connection, TaskCompletionSource<IpcEnvelope> Tcs);
}
