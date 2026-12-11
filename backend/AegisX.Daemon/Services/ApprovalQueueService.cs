using System.Collections.Generic;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Services;

public sealed class ApprovalQueueService : IApprovalQueueService
{
    private sealed class PendingEntry
    {
        public required PendingApprovalDto Request { get; init; }
        public required TaskCompletionSource<ApprovalOutcomeResult> Completion { get; init; }
    }

    private readonly object _sync = new();
    private readonly List<PendingEntry> _fifoQueue = [];
    private readonly Dictionary<string, PendingEntry> _byId = new(StringComparer.Ordinal);
    private readonly NamedPipeOptions _pipeOptions;
    private readonly ISessionApprovalRepository _sessionApprovals;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly ILogger<ApprovalQueueService> _logger;

    public ApprovalQueueService(
        IOptions<AegisOptions> options,
        ISessionApprovalRepository sessionApprovals,
        IIpcEventBroadcaster broadcaster,
        ILogger<ApprovalQueueService> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _pipeOptions = options.Value.NamedPipe;
        _sessionApprovals = sessionApprovals ?? throw new ArgumentNullException(nameof(sessionApprovals));
        _broadcaster = broadcaster ?? throw new ArgumentNullException(nameof(broadcaster));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public IReadOnlyList<PendingApprovalDto> GetPendingApprovals()
    {
        lock (_sync)
        {
            return _fifoQueue.Select(e => e.Request).ToList();
        }
    }

    public async Task<ApprovalOutcomeResult> RequestApprovalAsync(
        PendingApprovalDto request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var tcs = new TaskCompletionSource<ApprovalOutcomeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entry = new PendingEntry
        {
            Request = request,
            Completion = tcs
        };

        lock (_sync)
        {
            if (_byId.ContainsKey(request.Id))
            {
                throw new InvalidOperationException($"Duplicate pending approval request id '{request.Id}'.");
            }

            _fifoQueue.Add(entry);
            _byId[request.Id] = entry;
        }

        try
        {
            await _broadcaster.BroadcastAsync(IpcMessageTypes.ApprovalRequested, request, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            RemoveEntry(request.Id);
            return new ApprovalOutcomeResult(
                Approved: false,
                IsFromAskPrompt: true,
                Outcome: "cancelled",
                Reason: "Approval request cancelled before prompt delivery (fail-closed).",
                TriggeredRule: "Interactive Approval Cancelled (Fail-Closed)",
                ArgumentLabel: "Blocked Tool Argument");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to broadcast approval.requested for {RequestId}; continuing to await resolution.", request.Id);
        }

        var timeout = ResolveTimeout(request);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        try
        {
            return await tcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Timed out waiting for developer decision.
            if (RemoveEntry(request.Id) is null)
            {
                // Race: resolved right as timer fired; return the resolved result.
                return await tcs.Task.ConfigureAwait(false);
            }

            bool approvedOnTimeout = !_pipeOptions.FailClosedOnTimeout;
            string outcome = approvedOnTimeout ? "timeout_allow" : "timeout";
            string decision = approvedOnTimeout ? "Allow" : "Block";
            string reason = approvedOnTimeout
                ? "Approval request timed out (fail-open)"
                : "Approval request timed out (fail-closed)";
            string triggeredRule = approvedOnTimeout
                ? "Interactive Approval Timed Out (Allowed)"
                : "Interactive Approval Timed Out (Fail-Closed)";
            string argLabel = approvedOnTimeout
                ? "Approved Tool Argument"
                : "Timed Out Argument";

            var result = new ApprovalOutcomeResult(
                Approved: approvedOnTimeout,
                IsFromAskPrompt: true,
                Outcome: outcome,
                Reason: reason,
                TriggeredRule: triggeredRule,
                ArgumentLabel: argLabel);

            tcs.TrySetResult(result);

            await SafeBroadcastResolvedAsync(request.Id, outcome, decision, reason).ConfigureAwait(false);
            return result;
        }
        catch (OperationCanceledException)
        {
            if (RemoveEntry(request.Id) is not null)
            {
                var cancelledResult = new ApprovalOutcomeResult(
                    Approved: false,
                    IsFromAskPrompt: true,
                    Outcome: "cancelled",
                    Reason: "Approval request cancelled (fail-closed).",
                    TriggeredRule: "Interactive Approval Cancelled (Fail-Closed)",
                    ArgumentLabel: "Blocked Tool Argument");

                tcs.TrySetResult(cancelledResult);
                await SafeBroadcastResolvedAsync(request.Id, "cancelled", "Block", cancelledResult.Reason).ConfigureAwait(false);
                return cancelledResult;
            }

            return await tcs.Task.ConfigureAwait(false);
        }
    }

    public async Task<IpcAckResponse> ResolveAsync(
        string requestId,
        string outcome,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return new IpcAckResponse(false, "Approval requestId is required.");
        }

        var normalizedOutcome = (outcome ?? string.Empty).Trim().ToLowerInvariant();
        if (normalizedOutcome is not ("once" or "session" or "deny"))
        {
            return new IpcAckResponse(false, $"Unsupported approval outcome '{outcome}'. Expected 'once', 'session', or 'deny'.");
        }

        var entry = RemoveEntry(requestId.Trim());
        if (entry is null)
        {
            return new IpcAckResponse(false, $"Pending approval '{requestId}' was not found or has already been resolved.");
        }

        ApprovalOutcomeResult result;
        string broadcastOutcome = normalizedOutcome;
        string broadcastDecision;
        string broadcastReason;

        try
        {
            if (normalizedOutcome == "session")
            {
                await _sessionApprovals.GrantAsync(
                    entry.Request.AgentId,
                    entry.Request.Tool,
                    DateTimeOffset.UtcNow,
                    expiresUtc: null,
                    ct).ConfigureAwait(false);
            }

            bool approved = normalizedOutcome is "once" or "session";
            broadcastDecision = approved ? "Allow" : "Block";
            broadcastReason = normalizedOutcome switch
            {
                "once" => "Interactive approval granted once by developer.",
                "session" => "Interactive approval granted for current session.",
                _ => "Interactive approval denied by developer."
            };
            string triggeredRule = normalizedOutcome switch
            {
                "once" => "Interactive Approval (Allowed Once by Developer)",
                "session" => "Interactive Approval (Allowed for Session)",
                _ => "Interactive Approval Denied by Developer"
            };
            string argumentLabel = approved ? "Approved Tool Argument" : "Denied Tool Argument";

            result = new ApprovalOutcomeResult(
                Approved: approved,
                IsFromAskPrompt: true,
                Outcome: normalizedOutcome,
                Reason: broadcastReason,
                TriggeredRule: triggeredRule,
                ArgumentLabel: argumentLabel);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Failed to persist approval outcome '{Outcome}' for request {RequestId}; failing closed.",
                normalizedOutcome,
                entry.Request.Id);

            broadcastOutcome = "deny";
            broadcastDecision = "Block";
            broadcastReason = "Failed to persist approval decision (fail-closed).";
            result = new ApprovalOutcomeResult(
                Approved: false,
                IsFromAskPrompt: true,
                Outcome: "deny",
                Reason: broadcastReason,
                TriggeredRule: "Interactive Approval Persistence Error (Fail-Closed)",
                ArgumentLabel: "Denied Tool Argument");

            entry.Completion.TrySetResult(result);
            await SafeBroadcastResolvedAsync(entry.Request.Id, broadcastOutcome, broadcastDecision, broadcastReason).ConfigureAwait(false);
            return new IpcAckResponse(false, $"Failed to persist approval '{entry.Request.Id}': {ex.Message}");
        }

        entry.Completion.TrySetResult(result);

        await SafeBroadcastResolvedAsync(entry.Request.Id, broadcastOutcome, broadcastDecision, broadcastReason).ConfigureAwait(false);

        return new IpcAckResponse(true, $"Approval '{entry.Request.Id}' resolved as '{normalizedOutcome}'.");
    }

    private TimeSpan ResolveTimeout(PendingApprovalDto request)
    {
        var configured = TimeSpan.FromSeconds(Math.Clamp(_pipeOptions.ApprovalTimeoutSeconds, 1, 3600));
        if (request.ExpiresUtc != default && request.CreatedUtc != default && request.ExpiresUtc > request.CreatedUtc)
        {
            var remaining = request.ExpiresUtc - DateTimeOffset.UtcNow;
            if (remaining > TimeSpan.Zero && remaining < configured)
            {
                return remaining;
            }
        }

        return configured;
    }

    private PendingEntry? RemoveEntry(string requestId)
    {
        lock (_sync)
        {
            if (!_byId.Remove(requestId, out var entry))
            {
                return null;
            }

            _fifoQueue.Remove(entry);
            return entry;
        }
    }

    private async Task SafeBroadcastResolvedAsync(string requestId, string outcome, string decision, string reason)
    {
        try
        {
            await _broadcaster.BroadcastAsync(
                IpcMessageTypes.ApprovalResolved,
                new ApprovalResolvedEvent(requestId, outcome, decision, reason),
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to broadcast approval.resolved for {RequestId}.", requestId);
        }
    }
}
