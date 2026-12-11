using System.Globalization;
using System.Text;
using AegisX.McpProxy.Transport;

namespace AegisX.McpProxy.Transport;

/// <summary>
/// Thread-safe proxy diagnostic logger that writes strictly to <c>stderr</c> and local file sinks
/// under <c>%LOCALAPPDATA%\AegisX\logs</c>, guaranteeing <c>stdout</c> JSON-RPC framing stays clean.
/// </summary>
public sealed class ProxyDiagnosticLogger
{
    private readonly SynchronizedLineWriter? _stderrWriter;
    private readonly string? _logDirectory;
    private readonly object _fileSync = new();

    public ProxyDiagnosticLogger(SynchronizedLineWriter? stderrWriter, string? logDirectory = null)
    {
        _stderrWriter = stderrWriter;
        _logDirectory = ExpandPortableLogDirectory(logDirectory);
    }

    public async Task LogWarningAsync(string message, CancellationToken ct = default)
    {
        await WriteAsync("WRN", message, ct).ConfigureAwait(false);
    }

    public async Task LogErrorAsync(string message, CancellationToken ct = default)
    {
        await WriteAsync("ERR", message, ct).ConfigureAwait(false);
    }

    public async Task LogInfoAsync(string message, CancellationToken ct = default)
    {
        await WriteAsync("INF", message, ct).ConfigureAwait(false);
    }

    private async Task WriteAsync(string level, string message, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        if (_stderrWriter is not null)
        {
            try
            {
                await _stderrWriter.WriteLineAsync(message, ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        WriteToFileSafe(level, message);
    }

    private void WriteToFileSafe(string level, string message)
    {
        if (string.IsNullOrWhiteSpace(_logDirectory))
        {
            return;
        }

        try
        {
            var stamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff 'UTC'", CultureInfo.InvariantCulture);
            var line = $"[{stamp}] [{level}] [pid:{Environment.ProcessId}] {message}{Environment.NewLine}";
            var filePath = Path.Combine(
                _logDirectory,
                $"mcp-proxy-{DateTime.UtcNow.ToString("yyyyMMdd", CultureInfo.InvariantCulture)}.log");

            lock (_fileSync)
            {
                Directory.CreateDirectory(_logDirectory);
                File.AppendAllText(filePath, line, Encoding.UTF8);
            }
        }
        catch
        {
            // Never fail tool interception due to file log permissions.
        }
    }

    private static string? ExpandPortableLogDirectory(string? configured)
    {
        try
        {
            var raw = string.IsNullOrWhiteSpace(configured)
                ? Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "AegisX",
                    "logs")
                : Environment.ExpandEnvironmentVariables(configured.Trim());

            if (string.IsNullOrWhiteSpace(raw) || raw.Contains('%'))
            {
                var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrWhiteSpace(local))
                {
                    return Path.Combine(local, "AegisX", "logs");
                }

                return null;
            }

            return Path.GetFullPath(raw);
        }
        catch
        {
            return null;
        }
    }
}
