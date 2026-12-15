using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;

namespace AegisX.Services;

/// <summary>
/// Thread-safe, resilient Named Pipe NDJSON client for the WinUI 3 console.
/// Reuses <see cref="PipeEndpointHelper"/>, <see cref="NdjsonPipeStream"/>, and <see cref="IpcWireContracts"/>
/// directly from <c>AegisX.Daemon.Contracts</c>.
/// </summary>
public sealed class AegisPipeClient : IAsyncDisposable
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan[] BackoffScheduleMs =
    [
        TimeSpan.FromMilliseconds(500),
        TimeSpan.FromSeconds(1),
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(4),
        TimeSpan.FromSeconds(8),
        TimeSpan.FromSeconds(15)
    ];

    private sealed class ActiveConnection : IAsyncDisposable
    {
        public required NdjsonPipeStream Stream { get; init; }
        public required CancellationTokenSource LifetimeCts { get; init; }
        public Task? ReaderTask { get; set; }

        public bool IsActive => !LifetimeCts.IsCancellationRequested;

        public async ValueTask DisposeAsync()
        {
            try
            {
                await LifetimeCts.CancelAsync().ConfigureAwait(false);
            }
            catch
            {
            }

            try
            {
                await Stream.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }

            if (ReaderTask is not null)
            {
                try
                {
                    await ReaderTask.ConfigureAwait(false);
                }
                catch
                {
                }
            }

            LifetimeCts.Dispose();
        }
    }

    private sealed record PendingRpc(TaskCompletionSource<IpcEnvelope> Completion, string RequestType);

    private readonly DaemonLifecycleService _daemonLifecycle;
    private readonly string _clientVersion;
    private readonly SemaphoreSlim _stateLock = new(1, 1);
    private readonly SemaphoreSlim _wakeSignal = new(0, int.MaxValue);
    private readonly ConcurrentDictionary<string, PendingRpc> _pendingRequests = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Random _jitter = new();

    private ActiveConnection? _connection;
    private Task? _supervisorTask;
    private CancellationTokenSource? _attemptCts;
    private TaskCompletionSource<bool>? _reconnectAttemptCompletion;
    private string _endpoint = PipeEndpointHelper.DefaultEndpoint;
    private bool _desiredConnected = true;
    private volatile bool _shuttingDown;
    private int _reconnectRequested;
    private int _disposed;

    public AegisPipeClient(DaemonLifecycleService daemonLifecycle, string clientVersion = "1.4.2")
    {
        _daemonLifecycle = daemonLifecycle ?? throw new ArgumentNullException(nameof(daemonLifecycle));
        _clientVersion = string.IsNullOrWhiteSpace(clientVersion) ? "1.4.2" : clientVersion.Trim();
    }

    public event Action<bool, string>? ConnectionStateChanged;
    public event Action<StateSnapshotDto>? SnapshotReceived;
    public event Action<TelemetryCallDto>? TelemetryAppended;
    public event Action<TelemetryCallDto>? VerdictRecorded;
    public event Action<PendingApprovalDto>? ApprovalRequested;
    public event Action<ApprovalResolvedEvent>? ApprovalResolved;
    public event Action<ProxyListEvent>? ProxiesUpdated;
    public event Action<DetectedAgentDeltaEvent>? AgentStarted;
    public event Action<DetectedAgentDeltaEvent>? AgentUpdated;
    public event Action<AgentExitedEvent>? AgentExited;
    public event Action<ProjectRulesUpdatedEvent>? ProjectRulesUpdated;
    public event Action<CliExecutionModeStateDto>? CliExecutionModeChanged;
    public event Action<CliApprovalPromptDto>? CliApprovalRequested;
    public event Action<CliApprovalResolvedEvent>? CliApprovalResolved;
    public event Action<TrayMenuRequestedEvent>? TrayMenuRequested;
    public event Action<string>? NonFatalError;

    public bool IsConnected => Volatile.Read(ref _connection) is { IsActive: true };
    public string Endpoint => Volatile.Read(ref _endpoint);

    public async Task StartAsync(string? endpoint = null, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _stateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_shuttingDown)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(endpoint))
            {
                _endpoint = PipeEndpointHelper.NormalizeEndpoint(endpoint);
            }

            _desiredConnected = true;
            _supervisorTask ??= Task.Run(() => SuperviseConnectionLoopAsync(_disposeCts.Token), CancellationToken.None);
            ReleaseWakeSignal();
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async Task PauseAsync()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? oldAttemptCts = null;
        TaskCompletionSource<bool>? pendingReconnect = null;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _desiredConnected = false;
            oldAttemptCts = _attemptCts;
            _attemptCts = null;
            pendingReconnect = _reconnectAttemptCompletion;
            _reconnectAttemptCompletion = null;
            await CloseActiveConnectionLocked("Pipe paused by user.").ConfigureAwait(false);
            NotifyConnectionState(false, "Pipe: Disconnected");
            ReleaseWakeSignal();
        }
        finally
        {
            _stateLock.Release();
        }

        CancelAttemptSafely(oldAttemptCts);
        pendingReconnect?.TrySetResult(false);
    }

    public async Task ReconnectAsync(string? newEndpoint = null, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        CancellationTokenSource? oldAttemptCts = null;
        TaskCompletionSource<bool>? prevCompletion = null;
        TaskCompletionSource<bool> reconnectTcs;

        await _stateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_shuttingDown)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(newEndpoint))
            {
                _endpoint = PipeEndpointHelper.NormalizeEndpoint(newEndpoint);
            }

            _desiredConnected = true;
            Interlocked.Exchange(ref _reconnectRequested, 1);

            oldAttemptCts = _attemptCts;
            _attemptCts = null;
            prevCompletion = _reconnectAttemptCompletion;
            reconnectTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _reconnectAttemptCompletion = reconnectTcs;

            await CloseActiveConnectionLocked("Reconnecting to updated pipe endpoint.").ConfigureAwait(false);
            _supervisorTask ??= Task.Run(() => SuperviseConnectionLoopAsync(_disposeCts.Token), CancellationToken.None);
            ReleaseWakeSignal();
        }
        finally
        {
            _stateLock.Release();
        }

        prevCompletion?.TrySetResult(false);
        CancelAttemptSafely(oldAttemptCts);

        try
        {
            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            waitCts.CancelAfter(TimeSpan.FromSeconds(28));
            await reconnectTcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && !_disposeCts.IsCancellationRequested)
        {
        }
    }

    public Task<WorkspaceMutationResponse> RegisterWorkspaceAsync(WorkspaceRegisterRequest request, CancellationToken ct = default) =>
        SendRequestAsync<WorkspaceRegisterRequest, WorkspaceMutationResponse>(
            IpcMessageTypes.WorkspaceRegister,
            request,
            IpcMessageTypes.WorkspaceRegistered,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> DeleteWorkspaceAsync(WorkspaceDeleteRequest request, CancellationToken ct = default) =>
        SendRequestAsync<WorkspaceDeleteRequest, IpcAckResponse>(
            IpcMessageTypes.WorkspaceDelete,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> ToggleWorkspaceGuardAsync(WorkspaceToggleGuardRequest request, CancellationToken ct = default) =>
        SendRequestAsync<WorkspaceToggleGuardRequest, IpcAckResponse>(
            IpcMessageTypes.WorkspaceToggleGuard,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<WorkspaceMutationResponse> SetWorkspaceGuardAttachedAsync(WorkspaceSetGuardAttachedRequest request, CancellationToken ct = default) =>
        SendRequestAsync<WorkspaceSetGuardAttachedRequest, WorkspaceMutationResponse>(
            IpcMessageTypes.WorkspacesSetGuardAttached,
            request,
            IpcMessageTypes.WorkspaceRegistered,
            DefaultRequestTimeout,
            ct);

    public Task<WorkspaceMutationResponse> UpdateWorkspaceBasicRulesAsync(WorkspaceUpdateBasicRulesRequest request, CancellationToken ct = default) =>
        SendRequestAsync<WorkspaceUpdateBasicRulesRequest, WorkspaceMutationResponse>(
            IpcMessageTypes.WorkspacesUpdateBasicRules,
            request,
            IpcMessageTypes.WorkspaceRegistered,
            DefaultRequestTimeout,
            ct);

    public Task<AgentMutationResponse> AddAgentAsync(AgentAddRequest request, CancellationToken ct = default) =>
        SendRequestAsync<AgentAddRequest, AgentMutationResponse>(
            IpcMessageTypes.AgentAdd,
            request,
            IpcMessageTypes.AgentAdded,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> DeleteAgentAsync(AgentDeleteRequest request, CancellationToken ct = default) =>
        SendRequestAsync<AgentDeleteRequest, IpcAckResponse>(
            IpcMessageTypes.AgentDelete,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> UpdateAgentRulesAsync(AgentUpdateRulesRequest request, CancellationToken ct = default) =>
        SendRequestAsync<AgentUpdateRulesRequest, IpcAckResponse>(
            IpcMessageTypes.AgentUpdateRules,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<WorkspaceMutationResponse> ApplySafePresetAsync(AgentApplySafePresetRequest request, CancellationToken ct = default) =>
        SendRequestAsync<AgentApplySafePresetRequest, WorkspaceMutationResponse>(
            IpcMessageTypes.AgentApplySafePreset,
            request,
            IpcMessageTypes.WorkspaceRegistered,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> ResolveApprovalAsync(ApprovalResolveRequest request, CancellationToken ct = default) =>
        SendRequestAsync<ApprovalResolveRequest, IpcAckResponse>(
            IpcMessageTypes.ApprovalResolve,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> KillProxyAsync(ProxyKillRequest request, CancellationToken ct = default) =>
        SendRequestAsync<ProxyKillRequest, IpcAckResponse>(
            IpcMessageTypes.ProxyKill,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> RestartAllProxiesAsync(CancellationToken ct = default) =>
        SendRequestAsync<EmptyPayload, IpcAckResponse>(
            IpcMessageTypes.ProxyRestartAll,
            new EmptyPayload(),
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<TelemetryListResponse> QueryTelemetryAsync(TelemetryQueryRequest request, CancellationToken ct = default) =>
        SendRequestAsync<TelemetryQueryRequest, TelemetryListResponse>(
            IpcMessageTypes.TelemetryQuery,
            request,
            IpcMessageTypes.TelemetryList,
            DefaultRequestTimeout,
            ct);

    public Task<DetectedAgentsSnapshotDto> ListDetectedAgentsAsync(bool forceScan = false, CancellationToken ct = default) =>
        SendRequestAsync<AgentsListDetectedRequest, DetectedAgentsSnapshotDto>(
            IpcMessageTypes.AgentsListDetected,
            new AgentsListDetectedRequest(forceScan),
            IpcMessageTypes.DetectedAgentsList,
            DefaultRequestTimeout,
            ct);

    public Task<WorkspaceMutationResponse> GuardDetectedAgentAsync(AgentGuardRequest request, CancellationToken ct = default) =>
        SendRequestAsync<AgentGuardRequest, WorkspaceMutationResponse>(
            IpcMessageTypes.AgentsGuard,
            request,
            IpcMessageTypes.WorkspaceRegistered,
            DefaultRequestTimeout,
            ct);

    public Task<CliExecutionModeStateDto> GetCliExecutionModeAsync(CancellationToken ct = default) =>
        SendRequestAsync<EmptyPayload, CliExecutionModeStateDto>(
            IpcMessageTypes.CliGuardGetMode,
            new EmptyPayload(),
            IpcMessageTypes.CliGuardModeState,
            DefaultRequestTimeout,
            ct);

    public Task<CliExecutionModeStateDto> SetCliExecutionModeAsync(CliExecutionMode mode, CancellationToken ct = default) =>
        SendRequestAsync<SetCliExecutionModeRequest, CliExecutionModeStateDto>(
            IpcMessageTypes.CliGuardSetMode,
            new SetCliExecutionModeRequest(mode),
            IpcMessageTypes.CliGuardModeState,
            DefaultRequestTimeout,
            ct);

    public Task<IpcAckResponse> DecideCliApprovalAsync(CliApprovalDecisionRequest request, CancellationToken ct = default) =>
        SendRequestAsync<CliApprovalDecisionRequest, IpcAckResponse>(
            IpcMessageTypes.CliGuardDecide,
            request,
            IpcMessageTypes.Ack,
            DefaultRequestTimeout,
            ct);

    public Task<TrayStateDto> GetTrayStateAsync(CancellationToken ct = default) =>
        SendRequestAsync<EmptyPayload, TrayStateDto>(
            IpcMessageTypes.TrayGetState,
            new EmptyPayload(),
            IpcMessageTypes.TrayState,
            TimeSpan.FromSeconds(5),
            ct);

    public Task<TrayStateDto> SetTrayStartupAsync(bool enable, CancellationToken ct = default) =>
        SendRequestAsync<TraySetStartupRequest, TrayStateDto>(
            IpcMessageTypes.TraySetStartup,
            new TraySetStartupRequest(enable),
            IpcMessageTypes.TrayState,
            TimeSpan.FromSeconds(5),
            ct);

    public Task<IpcAckResponse> ShutdownDaemonAsync(CancellationToken ct = default) =>
        SendRequestAsync<EmptyPayload, IpcAckResponse>(
            IpcMessageTypes.TrayShutdownDaemon,
            new EmptyPayload(),
            IpcMessageTypes.Ack,
            TimeSpan.FromSeconds(5),
            ct);

    public Task<IpcAckResponse> SendDaemonShutdownAsync(CancellationToken ct = default) =>
        SendRequestAsync<EmptyPayload, IpcAckResponse>(
            IpcMessageTypes.DaemonShutdown,
            new EmptyPayload(),
            IpcMessageTypes.Ack,
            TimeSpan.FromMilliseconds(2000),
            ct);

    /// <summary>
    /// Disables automatic reconnect/restart while keeping any active pipe connection
    /// momentarily open so coordinated <c>daemon/shutdown</c> IPC can flush cleanly.
    /// </summary>
    public void PrepareForShutdown()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _shuttingDown = true;
        _desiredConnected = false;
        _daemonLifecycle.DisableAutoRestart();
    }

    public async Task DisableForShutdownAsync()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _shuttingDown = true;
        _desiredConnected = false;
        _daemonLifecycle.DisableAutoRestart();

        CancellationTokenSource? oldAttemptCts = null;
        TaskCompletionSource<bool>? pendingReconnect = null;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            oldAttemptCts = _attemptCts;
            _attemptCts = null;
            pendingReconnect = _reconnectAttemptCompletion;
            _reconnectAttemptCompletion = null;
            await CloseActiveConnectionLocked("Application shutting down.").ConfigureAwait(false);
            ReleaseWakeSignal();
        }
        finally
        {
            _stateLock.Release();
        }

        CancelAttemptSafely(oldAttemptCts);
        pendingReconnect?.TrySetResult(false);
        try { await _disposeCts.CancelAsync().ConfigureAwait(false); } catch { }
    }

    public async Task<TResponse> SendRequestAsync<TRequest, TResponse>(
        string requestType,
        TRequest payload,
        string expectedReplyType,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var conn = Volatile.Read(ref _connection);
        if (conn is not { IsActive: true })
        {
            throw new IOException("Daemon Named Pipe is not currently connected.");
        }

        var envelope = IpcEnvelope.Create(requestType, payload);
        var tcs = new TaskCompletionSource<IpcEnvelope>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingRequests[envelope.Id] = new PendingRpc(tcs, requestType);

        var effectiveTimeout = timeout ?? DefaultRequestTimeout;
        using var requestCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token, conn.LifetimeCts.Token);
        requestCts.CancelAfter(effectiveTimeout);

        try
        {
            await conn.Stream.WriteEnvelopeAsync(envelope, requestCts.Token).ConfigureAwait(false);
            var reply = await tcs.Task.WaitAsync(requestCts.Token).ConfigureAwait(false);

            if (!string.Equals(reply.Type, expectedReplyType, StringComparison.Ordinal) &&
                string.Equals(reply.Type, IpcMessageTypes.Ack, StringComparison.Ordinal))
            {
                var ack = reply.DeserializePayload<IpcAckResponse>();
                throw new InvalidOperationException(ack?.Message ?? $"Daemon rejected '{requestType}'.");
            }

            var result = reply.DeserializePayload<TResponse>();
            if (result is null)
            {
                throw new InvalidDataException($"Daemon reply '{reply.Type}' for '{requestType}' had a null payload.");
            }

            return result;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && !_disposeCts.IsCancellationRequested)
        {
            throw new TimeoutException($"Timed out after {effectiveTimeout.TotalSeconds:0.#}s waiting for '{requestType}' response.");
        }
        finally
        {
            _pendingRequests.TryRemove(envelope.Id, out _);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await _disposeCts.CancelAsync().ConfigureAwait(false);
        }
        catch
        {
        }

        ReleaseWakeSignal();

        if (_supervisorTask is not null)
        {
            try
            {
                await _supervisorTask.ConfigureAwait(false);
            }
            catch
            {
            }
        }

        await CloseActiveConnectionLocked("Pipe client disposed.").ConfigureAwait(false);
        _stateLock.Dispose();
        _wakeSignal.Dispose();
        _disposeCts.Dispose();
    }

    private async Task SuperviseConnectionLoopAsync(CancellationToken ct)
    {
        int attempt = 0;

        while (!ct.IsCancellationRequested && !_shuttingDown)
        {
            bool enabled;
            string endpoint;
            CancellationTokenSource attemptCts;
            TaskCompletionSource<bool>? pendingReconnectTcs;

            await _stateLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                enabled = _desiredConnected && !_shuttingDown;
                endpoint = _endpoint;
                if (Interlocked.Exchange(ref _reconnectRequested, 0) != 0)
                {
                    attempt = 0;
                }

                attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                _attemptCts?.Dispose();
                _attemptCts = attemptCts;
                pendingReconnectTcs = _reconnectAttemptCompletion;
            }
            finally
            {
                _stateLock.Release();
            }

            if (!enabled)
            {
                pendingReconnectTcs?.TrySetResult(false);
                if (_shuttingDown)
                {
                    break;
                }
                try
                {
                    await _wakeSignal.WaitAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                attempt = 0;
                continue;
            }

            var attemptCt = attemptCts.Token;

            try
            {
                string statusPrefix = attempt == 0 ? "Starting daemon..." : $"Reconnecting (attempt {attempt + 1})...";
                NotifyConnectionState(false, statusPrefix);

                var ensureResult = await _daemonLifecycle.EnsureDaemonRunningAsync(endpoint, allowSpawn: !_shuttingDown, attemptCt).ConfigureAwait(false);
                if (_shuttingDown)
                {
                    CompleteReconnectWaiter(pendingReconnectTcs, success: false);
                    break;
                }
                if (!ensureResult.IsReady)
                {
                    attempt++;
                    var errText = ensureResult.Error ?? ensureResult.StatusMessage;
                    NotifyConnectionState(false, ensureResult.StatusMessage);
                    RaiseNonFatalError(errText);
                    CompleteReconnectWaiter(pendingReconnectTcs, success: false);
                    await DelayWithJitterAsync(attempt, attemptCt).ConfigureAwait(false);
                    continue;
                }

                var conn = await ConnectAndSubscribeAsync(endpoint, attemptCt).ConfigureAwait(false);
                if (conn is null)
                {
                    attempt++;
                    NotifyConnectionState(false, "Daemon unreachable — retrying...");
                    CompleteReconnectWaiter(pendingReconnectTcs, success: false);
                    await DelayWithJitterAsync(attempt, attemptCt).ConfigureAwait(false);
                    continue;
                }

                attempt = 0;
                NotifyConnectionState(true, ensureResult.IsExternallyManaged ? "Pipe: Connected (External Daemon)" : "Pipe: Connected");
                CompleteReconnectWaiter(pendingReconnectTcs, success: true);

                // Hold here until the reader loop exits due to pipe drop, pause, or endpoint change.
                if (conn.ReaderTask is not null)
                {
                    await conn.ReaderTask.ConfigureAwait(false);
                }

                await _stateLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (ReferenceEquals(_connection, conn))
                    {
                        await CloseActiveConnectionLocked("Pipe connection closed.").ConfigureAwait(false);
                    }
                }
                finally
                {
                    _stateLock.Release();
                }

                if (_desiredConnected &&
                    !_shuttingDown &&
                    Volatile.Read(ref _reconnectRequested) == 0 &&
                    !ct.IsCancellationRequested)
                {
                    NotifyConnectionState(false, "Pipe disconnected — recovering...");
                    await DelayWithJitterAsync(1, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                CompleteReconnectWaiter(pendingReconnectTcs, success: false);
                break;
            }
            catch (OperationCanceledException) when (attemptCt.IsCancellationRequested)
            {
                // Interrupted immediately by ReconnectAsync() or PauseAsync(); loop straight away.
                CompleteReconnectWaiter(pendingReconnectTcs, success: false);
                attempt = 0;
            }
            catch (Exception ex)
            {
                attempt++;
                AegisClientLogger.Error("AegisPipeClient", "Unexpected exception in pipe supervisor loop.", ex);
                NotifyConnectionState(false, "Pipe error — retrying...");
                RaiseNonFatalError($"Daemon IPC error: {ex.Message}");
                CompleteReconnectWaiter(pendingReconnectTcs, success: false);
                await DelayWithJitterAsync(attempt, ct).ConfigureAwait(false);
            }
        }
    }

    private void CompleteReconnectWaiter(TaskCompletionSource<bool>? tcs, bool success)
    {
        if (tcs is null)
        {
            return;
        }

        tcs.TrySetResult(success);
        if (ReferenceEquals(_reconnectAttemptCompletion, tcs))
        {
            Interlocked.CompareExchange(ref _reconnectAttemptCompletion, null, tcs);
        }
    }

    private static void CancelAttemptSafely(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch
        {
        }
    }

    private async Task<ActiveConnection?> ConnectAndSubscribeAsync(string endpoint, CancellationToken ct)
    {
        string pipeName = PipeEndpointHelper.ExtractPipeName(endpoint);
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

        try
        {
            using var connectTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectTimeoutCts.CancelAfter(ConnectTimeout);
            await pipe.ConnectAsync(connectTimeoutCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or TimeoutException or UnauthorizedAccessException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            if (!ct.IsCancellationRequested)
            {
                AegisClientLogger.Warn("AegisPipeClient", $"ConnectAsync failed for '{endpoint}': {ex.Message}");
            }
            return null;
        }

        var ndjson = new NdjsonPipeStream(pipe, leaveOpen: false);
        var lifetimeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var conn = new ActiveConnection
        {
            Stream = ndjson,
            LifetimeCts = lifetimeCts
        };

        await _stateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_desiredConnected || !string.Equals(_endpoint, endpoint, StringComparison.OrdinalIgnoreCase))
            {
                await conn.DisposeAsync().ConfigureAwait(false);
                return null;
            }

            await CloseActiveConnectionLocked("Replaced by new pipe connection.").ConfigureAwait(false);
            _connection = conn;
            conn.ReaderTask = Task.Run(() => ReadLoopAsync(conn), CancellationToken.None);
        }
        finally
        {
            _stateLock.Release();
        }

        try
        {
            var snapshot = await SendRequestAsync<ConsoleSubscribeRequest, StateSnapshotDto>(
                IpcMessageTypes.ConsoleSubscribe,
                new ConsoleSubscribeRequest(_clientVersion),
                IpcMessageTypes.StateSnapshot,
                DefaultRequestTimeout,
                ct).ConfigureAwait(false);

            SafeInvoke(SnapshotReceived, snapshot, nameof(SnapshotReceived));
            return conn;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AegisPipeClient", $"console.subscribe handshake failed: {ex.Message}", ex);
            RaiseNonFatalError($"Failed to subscribe to daemon state: {ex.Message}");
            await _stateLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (ReferenceEquals(_connection, conn))
                {
                    await CloseActiveConnectionLocked("Handshake failed.").ConfigureAwait(false);
                }
            }
            finally
            {
                _stateLock.Release();
            }
            return null;
        }
    }

    private async Task ReadLoopAsync(ActiveConnection conn)
    {
        var token = conn.LifetimeCts.Token;

        try
        {
            while (!token.IsCancellationRequested)
            {
                IpcEnvelope? envelope;
                try
                {
                    envelope = await conn.Stream.ReadEnvelopeAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (JsonException ex)
                {
                    AegisClientLogger.Warn("AegisPipeClient", "Ignored malformed JSON frame from daemon pipe.", ex);
                    RaiseNonFatalError("Received malformed event frame from daemon.");
                    continue;
                }
                catch (InvalidDataException ex)
                {
                    AegisClientLogger.Error("AegisPipeClient", "IPC NDJSON frame size limit exceeded; reconnecting.", ex);
                    RaiseNonFatalError("Daemon message exceeded frame limit; reconnecting.");
                    break;
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                {
                    AegisClientLogger.Info("AegisPipeClient", $"Daemon pipe read stream ended: {ex.Message}");
                    break;
                }

                if (envelope is null)
                {
                    break;
                }

                if (_pendingRequests.TryRemove(envelope.Id, out var pending))
                {
                    pending.Completion.TrySetResult(envelope);
                    continue;
                }

                DispatchPushEventIsolated(envelope);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("AegisPipeClient", "Unhandled error inside pipe reader loop.", ex);
        }
        finally
        {
            try
            {
                await conn.LifetimeCts.CancelAsync().ConfigureAwait(false);
            }
            catch
            {
            }

            FailAllPendingRequests(new IOException("Named pipe connection closed before response arrived."));
        }
    }

    private void DispatchPushEventIsolated(IpcEnvelope envelope)
    {
        try
        {
            switch (envelope.Type)
            {
                case IpcMessageTypes.TelemetryAppended:
                    var telemetry = envelope.DeserializePayload<TelemetryCallDto>();
                    if (telemetry is not null)
                    {
                        SafeInvoke(TelemetryAppended, telemetry, IpcMessageTypes.TelemetryAppended);
                    }
                    break;

                case IpcMessageTypes.VerdictRecorded:
                    var verdict = envelope.DeserializePayload<TelemetryCallDto>();
                    if (verdict is not null)
                    {
                        SafeInvoke(VerdictRecorded, verdict, IpcMessageTypes.VerdictRecorded);
                    }
                    break;

                case IpcMessageTypes.ApprovalRequested:
                    var approval = envelope.DeserializePayload<PendingApprovalDto>();
                    if (approval is not null)
                    {
                        SafeInvoke(ApprovalRequested, approval, IpcMessageTypes.ApprovalRequested);
                    }
                    break;

                case IpcMessageTypes.ApprovalResolved:
                    var resolved = envelope.DeserializePayload<ApprovalResolvedEvent>();
                    if (resolved is not null)
                    {
                        SafeInvoke(ApprovalResolved, resolved, IpcMessageTypes.ApprovalResolved);
                    }
                    break;

                case IpcMessageTypes.ProxyUpdated:
                    var proxyList = envelope.DeserializePayload<ProxyListEvent>();
                    if (proxyList is not null)
                    {
                        SafeInvoke(ProxiesUpdated, proxyList, IpcMessageTypes.ProxyUpdated);
                    }
                    break;

                case IpcMessageTypes.AgentStarted:
                    var started = envelope.DeserializePayload<DetectedAgentDeltaEvent>();
                    if (started is not null)
                    {
                        SafeInvoke(AgentStarted, started, IpcMessageTypes.AgentStarted);
                    }
                    break;

                case IpcMessageTypes.AgentUpdated:
                    var updated = envelope.DeserializePayload<DetectedAgentDeltaEvent>();
                    if (updated is not null)
                    {
                        SafeInvoke(AgentUpdated, updated, IpcMessageTypes.AgentUpdated);
                    }
                    break;

                case IpcMessageTypes.AgentExited:
                    var exited = envelope.DeserializePayload<AgentExitedEvent>();
                    if (exited is not null)
                    {
                        SafeInvoke(AgentExited, exited, IpcMessageTypes.AgentExited);
                    }
                    break;

                case IpcMessageTypes.ProjectRulesUpdated:
                    var projectRulesUpdated = envelope.DeserializePayload<ProjectRulesUpdatedEvent>();
                    if (projectRulesUpdated is not null)
                    {
                        SafeInvoke(ProjectRulesUpdated, projectRulesUpdated, IpcMessageTypes.ProjectRulesUpdated);
                    }
                    break;

                case IpcMessageTypes.CliGuardModeChanged:
                case "cli-guard.mode_changed":
                    var modeState = envelope.DeserializePayload<CliExecutionModeStateDto>();
                    if (modeState is not null)
                    {
                        SafeInvoke(CliExecutionModeChanged, modeState, IpcMessageTypes.CliGuardModeChanged);
                    }
                    break;

                case IpcMessageTypes.CliGuardApprovalRequested:
                case "cli-guard.approval_requested":
                    var cliPrompt = envelope.DeserializePayload<CliApprovalPromptDto>();
                    if (cliPrompt is not null)
                    {
                        SafeInvoke(CliApprovalRequested, cliPrompt, IpcMessageTypes.CliGuardApprovalRequested);
                    }
                    break;

                case IpcMessageTypes.CliGuardApprovalResolved:
                case "cli-guard.approval_resolved":
                    var cliResolved = envelope.DeserializePayload<CliApprovalResolvedEvent>();
                    if (cliResolved is not null)
                    {
                        SafeInvoke(CliApprovalResolved, cliResolved, IpcMessageTypes.CliGuardApprovalResolved);
                    }
                    break;

                case IpcMessageTypes.TrayMenuRequested:
                    var trayReq = envelope.DeserializePayload<TrayMenuRequestedEvent>();
                    if (trayReq is not null)
                    {
                        SafeInvoke(TrayMenuRequested, trayReq, IpcMessageTypes.TrayMenuRequested);
                    }
                    break;

                case IpcMessageTypes.StateSnapshot:
                    var snapshot = envelope.DeserializePayload<StateSnapshotDto>();
                    if (snapshot is not null)
                    {
                        SafeInvoke(SnapshotReceived, snapshot, IpcMessageTypes.StateSnapshot);
                    }
                    break;
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AegisPipeClient", $"Failed to dispatch daemon push event '{envelope.Type}'.", ex);
        }
    }

    private void SafeInvoke<T>(Action<T>? handler, T arg, string eventName)
    {
        if (handler is null)
        {
            return;
        }

        try
        {
            handler.Invoke(arg);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("AegisPipeClient", $"Event subscriber failed handling '{eventName}'.", ex);
        }
    }

    private async Task CloseActiveConnectionLocked(string reason)
    {
        var existing = Interlocked.Exchange(ref _connection, null);
        if (existing is not null)
        {
            await existing.DisposeAsync().ConfigureAwait(false);
        }

        FailAllPendingRequests(new IOException(reason));
    }

    private void FailAllPendingRequests(Exception ex)
    {
        foreach (var key in _pendingRequests.Keys)
        {
            if (_pendingRequests.TryRemove(key, out var pending))
            {
                pending.Completion.TrySetException(ex);
            }
        }
    }

    private void NotifyConnectionState(bool connected, string status)
    {
        try
        {
            ConnectionStateChanged?.Invoke(connected, status);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AegisPipeClient", "Error notifying connection state change.", ex);
        }
    }

    private void RaiseNonFatalError(string message)
    {
        try
        {
            NonFatalError?.Invoke(message);
        }
        catch
        {
        }
    }

    private void ReleaseWakeSignal()
    {
        try
        {
            _wakeSignal.Release();
        }
        catch
        {
        }
    }

    private async Task DelayWithJitterAsync(int attempt, CancellationToken ct)
    {
        var baseDelay = BackoffScheduleMs[Math.Clamp(attempt - 1, 0, BackoffScheduleMs.Length - 1)];
        double factor = 0.8 + (_jitter.NextDouble() * 0.4); // +/- 20% jitter
        var delayMs = Math.Max(100, (int)(baseDelay.TotalMilliseconds * factor));

        // Allow WakeSignal (user click reconnect / pause) to wake early.
        using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        delayCts.CancelAfter(delayMs);
        try
        {
            await _wakeSignal.WaitAsync(delayCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Backoff elapsed cleanly.
        }
    }
}
