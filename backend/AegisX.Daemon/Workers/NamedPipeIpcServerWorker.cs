using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text.Json;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Infrastructure;
using AegisX.Daemon.Ipc;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Workers;

public sealed class NamedPipeIpcServerWorker : BackgroundService
{
    private readonly PipeSecurityFactory _pipeSecurityFactory;
    private readonly IpcRequestRouter _router;
    private readonly IIpcSubscriberRegistry _subscriberRegistry;
    private readonly NamedPipeOptions _pipeOptions;
    private readonly IPipeCallerVerifier _callerVerifier;
    private readonly ILogger<NamedPipeIpcServerWorker> _logger;

    public NamedPipeIpcServerWorker(
        PipeSecurityFactory pipeSecurityFactory,
        IpcRequestRouter router,
        IIpcSubscriberRegistry subscriberRegistry,
        IOptions<AegisOptions> options,
        ILogger<NamedPipeIpcServerWorker> logger,
        IPipeCallerVerifier? callerVerifier = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _pipeSecurityFactory = pipeSecurityFactory ?? throw new ArgumentNullException(nameof(pipeSecurityFactory));
        _router = router ?? throw new ArgumentNullException(nameof(router));
        _subscriberRegistry = subscriberRegistry ?? throw new ArgumentNullException(nameof(subscriberRegistry));
        _pipeOptions = options.Value.NamedPipe;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _callerVerifier = callerVerifier ?? new NamedPipeCallerVerifier();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        int maxClients = Math.Clamp(_pipeOptions.MaxConcurrentClients, 1, 256);
        using var connectionSlots = new SemaphoreSlim(maxClients, maxClients);
        var activeConnections = new ConcurrentDictionary<string, Task>();

        _logger.LogInformation(
            "AegisX Named Pipe IPC server listening on {Endpoint} (MaxConcurrentClients={MaxClients}, CurrentUserSidAcl={Acl}).",
            _pipeSecurityFactory.ResolveConfiguredEndpoint(),
            maxClients,
            _pipeOptions.RequireCurrentUserSidAcl);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await connectionSlots.WaitAsync(stoppingToken).ConfigureAwait(false);

                NamedPipeServerStream? serverStream = null;
                try
                {
                    serverStream = _pipeSecurityFactory.CreateServerStream();
                    await serverStream.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    if (serverStream is not null)
                    {
                        await serverStream.DisposeAsync().ConfigureAwait(false);
                    }

                    connectionSlots.Release();
                    break;
                }
                catch (Exception ex)
                {
                    if (serverStream is not null)
                    {
                        await serverStream.DisposeAsync().ConfigureAwait(false);
                    }

                    connectionSlots.Release();
                    _logger.LogError(ex, "Error accepting Named Pipe connection; retrying briefly.");
                    await Task.Delay(250, stoppingToken).ConfigureAwait(false);
                    continue;
                }

                var connectionId = Guid.NewGuid().ToString("N");
                var connectionTask = RunConnectionWithSlotReleaseAsync(
                    connectionId,
                    serverStream,
                    connectionSlots,
                    activeConnections,
                    stoppingToken);
                activeConnections[connectionId] = connectionTask;
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }

        if (!activeConnections.IsEmpty)
        {
            try
            {
                await Task.WhenAll(activeConnections.Values).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "One or more pipe connections terminated during shutdown.");
            }
        }
    }

    private async Task RunConnectionWithSlotReleaseAsync(
        string connectionId,
        NamedPipeServerStream serverStream,
        SemaphoreSlim connectionSlots,
        ConcurrentDictionary<string, Task> activeConnections,
        CancellationToken stoppingToken)
    {
        try
        {
            await HandleConnectionAsync(connectionId, serverStream, stoppingToken).ConfigureAwait(false);
        }
        finally
        {
            activeConnections.TryRemove(connectionId, out _);
            connectionSlots.Release();
        }
    }

    private async Task HandleConnectionAsync(
        string connectionId,
        NamedPipeServerStream serverStream,
        CancellationToken stoppingToken)
    {
        PipeCallerIdentity caller;
        try
        {
            caller = _callerVerifier.VerifyClient(serverStream.SafePipeHandle);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "IPC caller verification threw unexpectedly on {ConnectionId}; rejecting connection.", connectionId);
            caller = new PipeCallerIdentity(0, DateTimeOffset.MinValue, string.Empty, string.Empty, false, PipeCallerTrustLevel.Untrusted, "Caller verification exception.");
        }

        await using var pipeStream = new NdjsonPipeStream(serverStream, leaveOpen: false);
        using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var inFlightRequests = new ConcurrentDictionary<Task, byte>();

        if (caller.TrustLevel == PipeCallerTrustLevel.Untrusted)
        {
            _logger.LogWarning(
                "Rejected untrusted Named Pipe caller {ConnectionId}: PID={Pid}, Executable='{Exe}', RestrictedToken={Restricted}, Reason='{Reason}'.",
                connectionId,
                caller.Pid,
                caller.ExecutablePath,
                caller.IsRestrictedToken,
                caller.Reason);

            await RejectUntrustedCallerAsync(connectionId, pipeStream, caller, connectionCts.Token).ConfigureAwait(false);
            return;
        }

        _logger.LogDebug(
            "Accepted Named Pipe client connection {ConnectionId} (PID={Pid}, Executable='{Exe}', Trust={Trust}).",
            connectionId,
            caller.Pid,
            caller.ExecutableName,
            caller.TrustLevel);

        try
        {
            while (!connectionCts.IsCancellationRequested)
            {
                IpcEnvelope? envelope;
                try
                {
                    envelope = await pipeStream.ReadEnvelopeAsync(connectionCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (connectionCts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                {
                    _logger.LogDebug(ex, "Pipe client {ConnectionId} disconnected.", connectionId);
                    break;
                }
                catch (Exception ex) when (ex is JsonException or InvalidDataException)
                {
                    _logger.LogWarning(ex, "Closing pipe connection {ConnectionId} due to malformed NDJSON frame.", connectionId);
                    break;
                }

                if (envelope is null)
                {
                    break;
                }

                var requestTask = DispatchEnvelopeAsync(connectionId, pipeStream, envelope, caller.TrustLevel, connectionCts.Token);
                inFlightRequests[requestTask] = 0;
                _ = requestTask.ContinueWith(
                    t => inFlightRequests.TryRemove(t, out _),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        finally
        {
            _subscriberRegistry.UnregisterSubscriber(connectionId);

            try
            {
                connectionCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            if (!inFlightRequests.IsEmpty)
            {
                try
                {
                    await Task.WhenAll(inFlightRequests.Keys).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "In-flight requests for {ConnectionId} ended during disconnect.", connectionId);
                }
            }

            _logger.LogDebug("Closed Named Pipe client connection {ConnectionId}.", connectionId);
        }
    }

    private async Task RejectUntrustedCallerAsync(
        string connectionId,
        NdjsonPipeStream pipeStream,
        PipeCallerIdentity caller,
        CancellationToken ct)
    {
        try
        {
            string replyId = "handshake";
            using var peekCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            peekCts.CancelAfter(TimeSpan.FromMilliseconds(150));

            try
            {
                var firstFrame = await pipeStream.ReadEnvelopeAsync(peekCts.Token).ConfigureAwait(false);
                if (firstFrame is not null && !string.IsNullOrWhiteSpace(firstFrame.Id))
                {
                    replyId = firstFrame.Id;
                }
            }
            catch (OperationCanceledException)
            {
                // Client waited without writing; send handshake UnauthorizedCaller frame.
            }
            catch (Exception)
            {
                // Ignore read issues before sending UnauthorizedCaller response if stream is still writable.
            }

            var message = string.IsNullOrWhiteSpace(caller.ExecutableName)
                ? $"UnauthorizedCaller: process PID {caller.Pid} is not authorized to access AegisX IPC."
                : $"UnauthorizedCaller: '{caller.ExecutableName}' (PID {caller.Pid}) is not authorized to access AegisX IPC.";

            var denyEnvelope = IpcEnvelope.CreateReply(
                replyId,
                IpcMessageTypes.Ack,
                new IpcAckResponse(false, message));

            await pipeStream.WriteEnvelopeAsync(denyEnvelope, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            _logger.LogDebug(ex, "Untrusted pipe caller {ConnectionId} disconnected before UnauthorizedCaller frame completed.", connectionId);
        }
    }

    private async Task DispatchEnvelopeAsync(
        string connectionId,
        NdjsonPipeStream pipeStream,
        IpcEnvelope request,
        PipeCallerTrustLevel callerTrustLevel,
        CancellationToken ct)
    {
        try
        {
            var reply = await _router.RouteAsync(connectionId, pipeStream, request, callerTrustLevel, ct).ConfigureAwait(false);
            await pipeStream.WriteEnvelopeAsync(reply, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Connection closed or daemon shutting down.
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            _logger.LogDebug(ex, "Failed to write IPC reply for {MessageType} ({Id}) on {ConnectionId}; stream closed.", request.Type, request.Id, connectionId);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected failure dispatching {MessageType} ({Id}) on {ConnectionId}.", request.Type, request.Id, connectionId);
        }
    }
}
