using System.Buffers;
using System.Text;
using System.Text.Json;
using AegisX.Daemon.Contracts;
using AegisX.McpProxy.Hosting;
using AegisX.McpProxy.Ipc;
using AegisX.McpProxy.Transport;

namespace AegisX.McpProxy.Interception;

public sealed class McpStdioInterceptor
{
    public const int PolicyBlockedErrorCode = -32001;
    public const string DaemonUnavailableMessage = "Blocked by AegisX security policy: Daemon unavailable (fail-closed)";

    private readonly TextReader _input;
    private readonly SynchronizedLineWriter _stdoutWriter;
    private readonly SynchronizedLineWriter _stderrWriter;
    private readonly IDaemonIpcClient _daemonClient;
    private readonly IDownstreamTransport _downstream;
    private readonly bool _failClosedOnDaemonDisconnect;
    private readonly SusToolAndRugPullInspector _susInspector;
    private readonly bool _enableSusToolInspection;
    private readonly bool _terminateUpstreamOnRugPull;
    private readonly ProxyDiagnosticLogger? _diagnosticLogger;
    private readonly Func<bool>? _isCleanExitPassThroughActive;

    public McpStdioInterceptor(
        TextReader input,
        SynchronizedLineWriter stdoutWriter,
        SynchronizedLineWriter stderrWriter,
        IDaemonIpcClient daemonClient,
        IDownstreamTransport downstream,
        bool failClosedOnDaemonDisconnect = true,
        SusToolAndRugPullInspector? susInspector = null,
        bool enableSusToolInspection = true,
        bool terminateUpstreamOnRugPull = true,
        ProxyDiagnosticLogger? diagnosticLogger = null,
        Func<bool>? isCleanExitPassThroughActive = null)
    {
        _input = input ?? throw new ArgumentNullException(nameof(input));
        _stdoutWriter = stdoutWriter ?? throw new ArgumentNullException(nameof(stdoutWriter));
        _stderrWriter = stderrWriter ?? throw new ArgumentNullException(nameof(stderrWriter));
        _daemonClient = daemonClient ?? throw new ArgumentNullException(nameof(daemonClient));
        _downstream = downstream ?? throw new ArgumentNullException(nameof(downstream));
        _failClosedOnDaemonDisconnect = failClosedOnDaemonDisconnect;
        _susInspector = susInspector ?? new SusToolAndRugPullInspector();
        _enableSusToolInspection = enableSusToolInspection;
        _terminateUpstreamOnRugPull = terminateUpstreamOnRugPull;
        _diagnosticLogger = diagnosticLogger;
        _isCleanExitPassThroughActive = isCleanExitPassThroughActive;
    }

    public SusToolAndRugPullInspector SusInspector => _susInspector;

    public async Task RunAsync(CancellationToken ct = default)
    {
        var inFlightTasks = new List<Task>();

        try
        {
            while (!ct.IsCancellationRequested)
            {
                string? rawLine = await _input.ReadLineAsync(ct).ConfigureAwait(false);
                if (rawLine is null)
                {
                    break;
                }

                string line = rawLine.TrimEnd('\r').TrimStart('\uFEFF');
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                inFlightTasks.RemoveAll(static t => t.IsCompleted);

                var task = ProcessLineAsync(line, ct);
                if (!task.IsCompleted)
                {
                    inFlightTasks.Add(task);
                }
                else
                {
                    await task.ConfigureAwait(false);
                }
            }

            if (inFlightTasks.Count > 0)
            {
                await Task.WhenAll(inFlightTasks).ConfigureAwait(false);
            }

            await _downstream.CompleteInputAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (inFlightTasks.Count > 0)
            {
                try
                {
                    await Task.WhenAll(inFlightTasks).WaitAsync(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    /// <summary>
    /// Filters downstream MCP <c>stdout</c> responses prior to forwarding to the AI client.
    /// Pins <c>tools/list</c> definitions by SHA-256 and blocks/terminates mid-session rug-pull mutations.
    /// </summary>
    public async ValueTask<string?> FilterDownstreamLineAsync(string line, CancellationToken ct = default)
    {
        if (!_enableSusToolInspection || string.IsNullOrWhiteSpace(line))
        {
            return line;
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(line);
        }
        catch (JsonException)
        {
            return line;
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return line;
            }

            var inspection = _susInspector.InspectToolsListResponse(root);
            if (!inspection.IsBlocked)
            {
                return line;
            }

            var reason = FormatPolicyMessage(inspection.BlockReason);
            await LogDiagnosticAsync($"AegisX.McpProxy: {reason}").ConfigureAwait(false);

            if (inspection.IsRugPullDetected && _terminateUpstreamOnRugPull)
            {
                await LogDiagnosticAsync("AegisX.McpProxy: Terminating downstream MCP process tree via JobObjectHost due to rug-pull violation.")
                    .ConfigureAwait(false);
                _downstream.ForceTerminateTree();
            }

            if (root.TryGetProperty("id", out var idProp) && idProp.ValueKind != JsonValueKind.Undefined)
            {
                return BuildJsonRpcErrorResponse(idProp.GetRawText(), PolicyBlockedErrorCode, reason);
            }

            return null;
        }
    }

    private Task ProcessLineAsync(string line, CancellationToken ct)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(line);
        }
        catch (JsonException ex)
        {
            return LogDiagnosticAsync($"AegisX.McpProxy: Ignoring malformed JSON-RPC line on stdin: {ex.Message}");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object)
            {
                var inspection = InspectMessageObject(root);
                if (!inspection.RequiresInterception)
                {
                    return ForwardSafeAsync(line, ct);
                }

                if (inspection.ImmediateBlockReason is not null)
                {
                    return WritePolicyBlockAsync(inspection.HasId, inspection.IdRawJson, inspection.ImmediateBlockReason, ct);
                }

                return EvaluateAndRouteSingleAsync(
                    line,
                    inspection.HasId,
                    inspection.IdRawJson,
                    inspection.ToolName!,
                    inspection.ArgumentsJson!,
                    ct);
            }

            if (root.ValueKind == JsonValueKind.Array)
            {
                var batchItems = new List<BatchElementInspection>();
                bool anyIntercepted = false;

                foreach (var element in root.EnumerateArray())
                {
                    if (element.ValueKind == JsonValueKind.Object)
                    {
                        var inspection = InspectMessageObject(element);
                        if (inspection.RequiresInterception)
                        {
                            anyIntercepted = true;
                        }
                        batchItems.Add(new BatchElementInspection(inspection, element.GetRawText()));
                    }
                    else
                    {
                        batchItems.Add(new BatchElementInspection(MessageInspection.PassThrough, element.GetRawText()));
                    }
                }

                if (!anyIntercepted)
                {
                    return ForwardSafeAsync(line, ct);
                }

                return EvaluateAndRouteBatchAsync(line, batchItems, ct);
            }

            return LogDiagnosticAsync($"AegisX.McpProxy: Ignoring unsupported JSON-RPC root token '{root.ValueKind}'.");
        }
    }

    private async Task EvaluateAndRouteSingleAsync(
        string originalLine,
        bool hasId,
        string? idRawJson,
        string toolName,
        string argumentsJson,
        CancellationToken ct)
    {
        var outcome = await EvaluateSingleAsync(toolName, argumentsJson, ct).ConfigureAwait(false);
        if (outcome.Cancelled)
        {
            return;
        }

        if (outcome.Allowed)
        {
            await ForwardSafeAsync(originalLine, ct).ConfigureAwait(false);
            return;
        }

        await LogDiagnosticAsync($"AegisX.McpProxy: Blocked '{toolName}': {outcome.BlockMessage}").ConfigureAwait(false);
        if (hasId && idRawJson is not null)
        {
            var errorJson = BuildJsonRpcErrorResponse(idRawJson, PolicyBlockedErrorCode, outcome.BlockMessage!);
            await _stdoutWriter.WriteLineAsync(errorJson, ct).ConfigureAwait(false);
        }
    }

    private async Task EvaluateAndRouteBatchAsync(
        string originalLine,
        List<BatchElementInspection> items,
        CancellationToken ct)
    {
        var forwardedRawItems = new List<string>(items.Count);
        var errorResponses = new List<string>();

        foreach (var item in items)
        {
            var inspection = item.Inspection;
            if (!inspection.RequiresInterception)
            {
                forwardedRawItems.Add(item.RawJson);
                continue;
            }

            if (inspection.ImmediateBlockReason is not null)
            {
                var msg = FormatPolicyMessage(inspection.ImmediateBlockReason);
                await LogDiagnosticAsync($"AegisX.McpProxy: Blocked item in batch: {msg}").ConfigureAwait(false);
                if (inspection.HasId && inspection.IdRawJson is not null)
                {
                    errorResponses.Add(BuildJsonRpcErrorResponse(inspection.IdRawJson, PolicyBlockedErrorCode, msg));
                }
                continue;
            }

            var outcome = await EvaluateSingleAsync(inspection.ToolName!, inspection.ArgumentsJson!, ct)
                .ConfigureAwait(false);
            if (outcome.Cancelled)
            {
                return;
            }

            if (outcome.Allowed)
            {
                forwardedRawItems.Add(item.RawJson);
            }
            else
            {
                await LogDiagnosticAsync($"AegisX.McpProxy: Blocked '{inspection.ToolName}' in batch: {outcome.BlockMessage}")
                    .ConfigureAwait(false);
                if (inspection.HasId && inspection.IdRawJson is not null)
                {
                    errorResponses.Add(BuildJsonRpcErrorResponse(inspection.IdRawJson, PolicyBlockedErrorCode, outcome.BlockMessage!));
                }
            }
        }

        if (errorResponses.Count == 0 && forwardedRawItems.Count == items.Count)
        {
            await ForwardSafeAsync(originalLine, ct).ConfigureAwait(false);
            return;
        }

        if (forwardedRawItems.Count > 0)
        {
            string forwardedBatch = string.Concat("[", string.Join(",", forwardedRawItems), "]");
            await ForwardSafeAsync(forwardedBatch, ct).ConfigureAwait(false);
        }

        if (errorResponses.Count > 0)
        {
            string batchResponse = string.Concat("[", string.Join(",", errorResponses), "]");
            await _stdoutWriter.WriteLineAsync(batchResponse, ct).ConfigureAwait(false);
        }
    }

    private async Task<EvaluationOutcome> EvaluateSingleAsync(
        string toolName,
        string argumentsJson,
        CancellationToken ct)
    {
        if (_enableSusToolInspection)
        {
            var safety = _susInspector.InspectCallSafety(toolName, argumentsJson);
            if (safety.Verdict == CallSafetyVerdict.ForceBlockImmediate)
            {
                return EvaluationOutcome.FromBlock(FormatPolicyMessage(safety.Reason));
            }
        }

        string callId = Guid.NewGuid().ToString("N");
        ToolDecisionResponse decision;
        try
        {
            decision = await _daemonClient
                .EvaluateToolAsync(callId, toolName, argumentsJson, argumentsSummary: null, ct)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return EvaluationOutcome.FromCancelled();
        }
        catch (Exception ex)
        {
            await LogDiagnosticAsync($"AegisX.McpProxy: Daemon evaluation failed for '{toolName}': {ex.Message}")
                .ConfigureAwait(false);

            if (_isCleanExitPassThroughActive?.Invoke() == true)
            {
                return EvaluationOutcome.FromAllow();
            }

            if (_failClosedOnDaemonDisconnect)
            {
                return EvaluationOutcome.FromBlock(DaemonUnavailableMessage);
            }

            return EvaluationOutcome.FromAllow();
        }

        if (string.Equals(decision.Decision, "Allow", StringComparison.OrdinalIgnoreCase))
        {
            return EvaluationOutcome.FromAllow();
        }

        string formatted = FormatPolicyMessage(decision.Reason);
        return EvaluationOutcome.FromBlock(formatted);
    }

    private async Task ForwardSafeAsync(string line, CancellationToken ct)
    {
        try
        {
            await _downstream.WriteLineToStdinAsync(line, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            await LogDiagnosticAsync($"AegisX.McpProxy: Failed forwarding message to downstream process: {ex.Message}")
                .ConfigureAwait(false);
        }
    }

    private async Task WritePolicyBlockAsync(bool hasId, string? idRawJson, string reason, CancellationToken ct)
    {
        string message = FormatPolicyMessage(reason);
        await LogDiagnosticAsync($"AegisX.McpProxy: {message}").ConfigureAwait(false);
        if (hasId && idRawJson is not null)
        {
            string errorJson = BuildJsonRpcErrorResponse(idRawJson, PolicyBlockedErrorCode, message);
            await _stdoutWriter.WriteLineAsync(errorJson, ct).ConfigureAwait(false);
        }
    }

    private async Task LogDiagnosticAsync(string message)
    {
        if (_diagnosticLogger is not null)
        {
            await _diagnosticLogger.LogWarningAsync(message, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        try
        {
            await _stderrWriter.WriteLineAsync(message, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static MessageInspection InspectMessageObject(JsonElement obj)
    {
        bool hasId = obj.TryGetProperty("id", out var idProp) && idProp.ValueKind != JsonValueKind.Undefined;
        string? idRawJson = hasId ? idProp.GetRawText() : null;

        if (!obj.TryGetProperty("method", out var methodProp) || methodProp.ValueKind != JsonValueKind.String)
        {
            return MessageInspection.PassThrough;
        }

        string? method = methodProp.GetString();
        if (string.Equals(method, "tools/call", StringComparison.Ordinal))
        {
            if (!obj.TryGetProperty("params", out var paramsProp) || paramsProp.ValueKind != JsonValueKind.Object)
            {
                return new MessageInspection(true, hasId, idRawJson, null, null, "Missing or invalid params in tools/call");
            }

            if (!paramsProp.TryGetProperty("name", out var nameProp) ||
                nameProp.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(nameProp.GetString()))
            {
                return new MessageInspection(true, hasId, idRawJson, null, null, "Missing tool name in tools/call");
            }

            string toolName = nameProp.GetString()!.Trim();
            string argumentsJson = "{}";
            if (paramsProp.TryGetProperty("arguments", out var argsProp) &&
                argsProp.ValueKind is not JsonValueKind.Null and not JsonValueKind.Undefined)
            {
                argumentsJson = argsProp.GetRawText();
            }

            return new MessageInspection(true, hasId, idRawJson, toolName, argumentsJson, null);
        }

        if (string.Equals(method, "resources/read", StringComparison.Ordinal))
        {
            if (obj.TryGetProperty("params", out var paramsProp) &&
                paramsProp.ValueKind == JsonValueKind.Object &&
                paramsProp.TryGetProperty("uri", out var uriProp) &&
                uriProp.ValueKind == JsonValueKind.String)
            {
                string? uri = uriProp.GetString();
                if (!string.IsNullOrWhiteSpace(uri))
                {
                    string trimmedUri = uri.Trim();
                    string argumentsJson = JsonSerializer.Serialize(new { uri = trimmedUri });
                    bool isLocalFileUri =
                        (Uri.TryCreate(trimmedUri, UriKind.Absolute, out var parsedUri) && parsedUri.IsFile) ||
                        trimmedUri.StartsWith("file:", StringComparison.OrdinalIgnoreCase);

                    string mappedTool = isLocalFileUri ? "read_file" : "fetch_url";
                    return new MessageInspection(true, hasId, idRawJson, mappedTool, argumentsJson, null);
                }
            }

            return MessageInspection.PassThrough;
        }

        return MessageInspection.PassThrough;
    }

    internal static string FormatPolicyMessage(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return "Blocked by AegisX security policy: Denied by security policy";
        }

        var trimmed = reason.Trim();
        if (trimmed.StartsWith("AegisX restricts ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("AegisX protects ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("Blocked by AegisX security policy:", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        return $"Blocked by AegisX security policy: {trimmed}";
    }

    internal static string BuildJsonRpcErrorResponse(string idRawJson, int code, string message)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("jsonrpc", "2.0");
            writer.WritePropertyName("id");
            writer.WriteRawValue(idRawJson);
            writer.WriteStartObject("error");
            writer.WriteNumber("code", code);
            writer.WriteString("message", message);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private readonly record struct MessageInspection(
        bool RequiresInterception,
        bool HasId,
        string? IdRawJson,
        string? ToolName,
        string? ArgumentsJson,
        string? ImmediateBlockReason)
    {
        public static readonly MessageInspection PassThrough = new(false, false, null, null, null, null);
    }

    private readonly record struct BatchElementInspection(MessageInspection Inspection, string RawJson);

    private readonly record struct EvaluationOutcome(bool Allowed, bool Cancelled, string? BlockMessage)
    {
        public static EvaluationOutcome FromAllow() => new(true, false, null);
        public static EvaluationOutcome FromCancelled() => new(false, true, null);
        public static EvaluationOutcome FromBlock(string message) => new(false, false, message);
    }
}
