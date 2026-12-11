namespace AegisX.McpProxy.Hosting;

public interface IDownstreamTransport : IAsyncDisposable
{
    int? ProcessId { get; }
    bool HasExited { get; }
    Task WriteLineToStdinAsync(string line, CancellationToken ct = default);
    Task CompleteInputAsync();
    Task<int> WaitForExitAsync(CancellationToken ct = default);
    void ForceTerminateTree() { }
}
