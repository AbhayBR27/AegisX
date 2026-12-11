using AegisX.Daemon.Contracts;

namespace AegisX.McpProxy.Ipc;

public sealed class DaemonUnavailableException : IOException
{
    public DaemonUnavailableException(string message) : base(message) { }
    public DaemonUnavailableException(string message, Exception innerException) : base(message, innerException) { }
}

public interface IDaemonIpcClient : IAsyncDisposable
{
    bool IsConnected { get; }
    string? ProxyId { get; }

    Task<bool> ConnectAndRegisterAsync(CancellationToken ct = default);

    Task<ToolDecisionResponse> EvaluateToolAsync(
        string callId,
        string toolName,
        string argumentsJson,
        string? argumentsSummary = null,
        CancellationToken ct = default);

    Task UnregisterAsync(CancellationToken ct = default);
}
