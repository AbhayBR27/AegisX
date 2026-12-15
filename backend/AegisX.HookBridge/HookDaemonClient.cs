using System.IO.Pipes;
using System.Text.Json.Nodes;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;

namespace AegisX.HookBridge;

internal static class HookDaemonClient
{
    public const int DefaultConnectTimeoutMs = 1500;
    public const int DefaultDecisionTimeoutMs = 65000;

    public static async Task<ToolDecisionResponse> EvaluateAsync(
        string? endpointOverride,
        PolicyHookEvaluateRequest request,
        int connectTimeoutMs = DefaultConnectTimeoutMs,
        int decisionTimeoutMs = DefaultDecisionTimeoutMs,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var resolvedEndpoint = PipeEndpointHelper.ResolveEndpoint(
            string.IsNullOrWhiteSpace(endpointOverride) ? PipeEndpointHelper.DefaultEndpoint : endpointOverride,
            scopeByUserSid: string.IsNullOrWhiteSpace(endpointOverride));

        var pipeName = PipeEndpointHelper.ExtractPipeName(resolvedEndpoint);
        var callId = $"hook-{Guid.NewGuid():N}"[..20];

        if (DaemonCleanExitState.IsCleanExitPassThroughActive(resolvedEndpoint))
        {
            return EvaluateOfflineFailClosed(callId, request, resolvedEndpoint);
        }

        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(connectTimeoutMs);
            await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or TimeoutException or UnauthorizedAccessException)
        {
            return EvaluateOfflineFailClosed(callId, request, resolvedEndpoint);
        }

        using var stream = new NdjsonPipeStream(pipe, leaveOpen: false);
        var envelope = IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, request, callId);

        using var decisionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        decisionCts.CancelAfter(decisionTimeoutMs);

        try
        {
            await stream.WriteEnvelopeAsync(envelope, decisionCts.Token).ConfigureAwait(false);
            var reply = await stream.ReadEnvelopeAsync(decisionCts.Token).ConfigureAwait(false);

            if (reply is null)
            {
                return EvaluateOfflineFailClosed(callId, request, resolvedEndpoint);
            }

            var decision = reply.DeserializePayload<ToolDecisionResponse>();
            if (decision is not null)
            {
                return decision;
            }

            return EvaluateOfflineFailClosed(callId, request, resolvedEndpoint);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException)
        {
            return EvaluateOfflineFailClosed(callId, request, resolvedEndpoint);
        }
    }

    internal static ToolDecisionResponse EvaluateOfflineFailClosed(
        string callId,
        PolicyHookEvaluateRequest request,
        string? resolvedEndpoint = null,
        string? stateDirectoryOverride = null)
    {
        if (DaemonCleanExitState.IsCleanExitPassThroughActive(resolvedEndpoint, stateDirectoryOverride))
        {
            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Allow",
                TelemetryDecision: TelemetryDecision.Allowed,
                IsFromAskPrompt: false,
                Reason: "Allowed: AegisX exited cleanly (pass-through mode).",
                TriggeredRule: "Daemon Clean Exit (Pass-Through)",
                ArgumentLabel: "Hook Context");
        }

        var candidates = new List<string>();
        if (request.TargetPaths is not null)
        {
            candidates.AddRange(request.TargetPaths);
        }

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory))
        {
            candidates.Add(request.WorkingDirectory);
        }

        foreach (var candidate in candidates)
        {
            if (TryFindOfflineWorkspaceMarker(candidate, out var guardedRoot))
            {
                if (string.Equals(request.ToolName, ToolActionMapper.PreInvocationTool, StringComparison.OrdinalIgnoreCase))
                {
                    return new ToolDecisionResponse(
                        CallId: callId,
                        Decision: "Block",
                        TelemetryDecision: TelemetryDecision.Blocked,
                        IsFromAskPrompt: false,
                        Reason: ToolActionMapper.BuildPreInvocationTerminateMessage(guardedRoot),
                        TriggeredRule: "PreInvocation Terminate (Offline Fail-Closed)",
                        ArgumentLabel: "PreInvocation Workspace Guard");
                }

                return new ToolDecisionResponse(
                    CallId: callId,
                    Decision: "Block",
                    TelemetryDecision: TelemetryDecision.Blocked,
                    IsFromAskPrompt: false,
                    Reason: $"AegisX is blocking this folder ('{guardedRoot}') while Guard is attached and the security daemon is offline. Stop immediately and tell the user that AegisX is blocking this folder.",
                    TriggeredRule: "AegisX Daemon Offline (Fail-Closed)",
                    ArgumentLabel: "Blocked Tool Argument");
            }
        }

        // Even when no workspace marker exists on disk, unexpected daemon offline (!cleanExit)
        // fails closed on all mutating and sensitive tools rather than blindly allowing execution.
        var canonicalTool = ToolActionMapper.NormalizeTool(request.ToolName);
        if (ToolActionMapper.IsAgentCommandRuleTool(canonicalTool))
        {
            return new ToolDecisionResponse(
                CallId: callId,
                Decision: "Block",
                TelemetryDecision: TelemetryDecision.Blocked,
                IsFromAskPrompt: false,
                Reason: $"AegisX blocked '{canonicalTool}' because the security daemon is offline without clean exit (fail-closed).",
                TriggeredRule: "AegisX Daemon Offline Mutating Tool Block (Fail-Closed)",
                ArgumentLabel: "Blocked Tool Argument");
        }

        return new ToolDecisionResponse(
            CallId: callId,
            Decision: "Allow",
            TelemetryDecision: TelemetryDecision.Allowed,
            IsFromAskPrompt: false,
            Reason: "AegisX daemon offline on unguarded read path.",
            TriggeredRule: "Daemon Offline (Unguarded Read Bypass)",
            ArgumentLabel: "Hook Context");
    }

    internal static bool IsInsideOfflineGuardedFolder(string? path) =>
        TryFindOfflineWorkspaceMarker(path, out _);

    private static bool TryFindOfflineWorkspaceMarker(
        string? path,
        out string? guardedRoot)
    {
        guardedRoot = null;
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            var full = Path.GetFullPath(path.Trim());
            var dir = File.Exists(full) ? new FileInfo(full).Directory : new DirectoryInfo(full);
            for (int depth = 0; depth < 24 && dir is not null; depth++, dir = dir.Parent)
            {
                foreach (var folderName in new[] { ".agent-rules", ".class" })
                {
                    var markerDir = Path.Combine(dir.FullName, folderName);
                    if (!Directory.Exists(markerDir))
                    {
                        continue;
                    }

                    // Never trust unsigned policy.json contents to fail open or downgrade protection.
                    // Read workspacePath solely as an optional display label fallback; any .agent-rules/.class
                    // marker folder fails closed whenever the daemon is unreachable without clean exit.
                    string? labeledRoot = null;
                    var policyPath = Path.Combine(markerDir, "policy.json");
                    if (File.Exists(policyPath))
                    {
                        try
                        {
                            var node = JsonNode.Parse(File.ReadAllText(policyPath)) as JsonObject;
                            labeledRoot = node?["workspacePath"]?.GetValue<string>();
                        }
                        catch
                        {
                        }
                    }

                    guardedRoot = !string.IsNullOrWhiteSpace(labeledRoot) ? labeledRoot : dir.FullName;
                    return true;
                }
            }
        }
        catch
        {
        }

        return false;
    }
}
