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

        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(connectTimeoutMs);
            await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or TimeoutException or UnauthorizedAccessException)
        {
            return EvaluateOfflineFailClosed(callId, request);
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
                return EvaluateOfflineFailClosed(callId, request);
            }

            var decision = reply.DeserializePayload<ToolDecisionResponse>();
            if (decision is not null)
            {
                return decision;
            }

            return EvaluateOfflineFailClosed(callId, request);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException)
        {
            return EvaluateOfflineFailClosed(callId, request);
        }
    }

    internal static ToolDecisionResponse EvaluateOfflineFailClosed(string callId, PolicyHookEvaluateRequest request)
    {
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
            if (TryFindOfflineGuardedWorkspace(candidate, out var guardedRoot, out var blockedBasicLabels))
            {
                if (string.Equals(request.ToolName, ToolActionMapper.PreInvocationTool, StringComparison.OrdinalIgnoreCase))
                {
                    if (blockedBasicLabels.Count == 0)
                    {
                        return new ToolDecisionResponse(
                            CallId: callId,
                            Decision: "Allow",
                            TelemetryDecision: TelemetryDecision.Allowed,
                            IsFromAskPrompt: false,
                            Reason: "Allowed by offline workspace policy.",
                            TriggeredRule: "PreInvocation Allowed (Offline)",
                            ArgumentLabel: "Hook Context");
                    }

                    bool fullBlock = blockedBasicLabels.Count >= ToolActionMapper.BasicRuleTools.Count;
                    return new ToolDecisionResponse(
                        CallId: callId,
                        Decision: "Block",
                        TelemetryDecision: TelemetryDecision.Blocked,
                        IsFromAskPrompt: false,
                        Reason: fullBlock
                            ? ToolActionMapper.BuildPreInvocationTerminateMessage(guardedRoot)
                            : ToolActionMapper.BuildPreInvocationDirectiveMessage(string.Join(", ", blockedBasicLabels), guardedRoot),
                        TriggeredRule: fullBlock
                            ? "PreInvocation Terminate (Offline Fail-Closed)"
                            : "PreInvocation Directive (Offline Fail-Closed)",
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

        return new ToolDecisionResponse(
            CallId: callId,
            Decision: "Allow",
            TelemetryDecision: TelemetryDecision.Allowed,
            IsFromAskPrompt: false,
            Reason: "AegisX daemon offline on unguarded path.",
            TriggeredRule: "Daemon Offline (Unguarded Bypass)",
            ArgumentLabel: "Hook Context");
    }

    internal static bool IsInsideOfflineGuardedFolder(string? path) =>
        TryFindOfflineGuardedWorkspace(path, out _, out _);

    private static bool TryFindOfflineGuardedWorkspace(
        string? path,
        out string? guardedRoot,
        out List<string> blockedBasicLabels)
    {
        guardedRoot = null;
        blockedBasicLabels = [];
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
                    var policyPath = Path.Combine(dir.FullName, folderName, "policy.json");
                    if (!File.Exists(policyPath))
                    {
                        continue;
                    }

                    var node = JsonNode.Parse(File.ReadAllText(policyPath)) as JsonObject;
                    if (node?["isGuardAttached"]?.GetValue<bool>() == true)
                    {
                        guardedRoot = node?["workspacePath"]?.GetValue<string>() ?? dir.FullName;

                        if (node?["basicRules"] is JsonArray basicArr)
                        {
                            foreach (var item in basicArr)
                            {
                                if (item is JsonObject ruleObj &&
                                    string.Equals(ruleObj["decision"]?.GetValue<string>(), "Block", StringComparison.OrdinalIgnoreCase))
                                {
                                    var label = ruleObj["tool"]?.GetValue<string>() switch
                                    {
                                        ToolActionMapper.ReadFile => "read",
                                        ToolActionMapper.ListDirectory => "directory listing",
                                        ToolActionMapper.SearchFile => "file search",
                                        var other => other ?? "read"
                                    };
                                    blockedBasicLabels.Add(label);
                                }
                            }
                        }
                        else
                        {
                            blockedBasicLabels.AddRange(["read", "directory listing", "file search"]);
                        }

                        return true;
                    }
                }
            }
        }
        catch
        {
        }

        return false;
    }
}
