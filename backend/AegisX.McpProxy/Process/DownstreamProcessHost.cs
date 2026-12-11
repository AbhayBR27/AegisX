using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using AegisX.McpProxy.Transport;
using AegisX.Proxy;

namespace AegisX.McpProxy.Hosting;

public sealed class DownstreamProcessHost : IDownstreamTransport
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly string _targetCommand;
    private readonly IReadOnlyList<string> _targetArgs;
    private readonly bool _useWindowsJobObjects;
    private readonly SynchronizedLineWriter _stdoutWriter;
    private readonly SynchronizedLineWriter _stderrWriter;
    private readonly string? _workingDirectory;
    private readonly Func<string, CancellationToken, ValueTask<string?>>? _downstreamLineFilter;
    private readonly SemaphoreSlim _stdinLock = new(1, 1);

    private System.Diagnostics.Process? _process;
    private JobObjectHost? _jobObjectHost;
    private CancellationTokenSource? _pumpCts;
    private Task? _stdoutPumpTask;
    private Task? _stderrPumpTask;
    private bool _inputCompleted;
    private int _disposed;

    public DownstreamProcessHost(
        string targetCommand,
        IReadOnlyList<string> targetArgs,
        bool useWindowsJobObjects,
        SynchronizedLineWriter stdoutWriter,
        SynchronizedLineWriter stderrWriter,
        string? workingDirectory = null,
        Func<string, CancellationToken, ValueTask<string?>>? downstreamLineFilter = null)
    {
        if (string.IsNullOrWhiteSpace(targetCommand))
        {
            throw new ArgumentException("Target command must not be empty.", nameof(targetCommand));
        }

        _targetCommand = targetCommand;
        _targetArgs = targetArgs ?? throw new ArgumentNullException(nameof(targetArgs));
        _useWindowsJobObjects = useWindowsJobObjects;
        _stdoutWriter = stdoutWriter ?? throw new ArgumentNullException(nameof(stdoutWriter));
        _stderrWriter = stderrWriter ?? throw new ArgumentNullException(nameof(stderrWriter));
        _workingDirectory = workingDirectory;
        _downstreamLineFilter = downstreamLineFilter;
    }

    public int? ProcessId => _process?.Id;

    public bool HasExited
    {
        get
        {
            var proc = _process;
            if (proc is null)
            {
                return false;
            }

            try
            {
                return proc.HasExited;
            }
            catch (InvalidOperationException)
            {
                return true;
            }
        }
    }

    public void Start(CancellationToken pumpCancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_process is not null)
        {
            throw new InvalidOperationException("Downstream process has already been started.");
        }

        var resolvedCommand = ResolveCommandPath(_targetCommand);

        var startInfo = new ProcessStartInfo
        {
            FileName = resolvedCommand,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = Utf8NoBom,
            StandardOutputEncoding = Utf8NoBom,
            StandardErrorEncoding = Utf8NoBom
        };

        if (!string.IsNullOrWhiteSpace(_workingDirectory))
        {
            startInfo.WorkingDirectory = _workingDirectory;
        }

        foreach (var arg in _targetArgs)
        {
            startInfo.ArgumentList.Add(arg);
        }

        var process = new System.Diagnostics.Process { StartInfo = startInfo };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException($"Failed to start downstream process '{_targetCommand}'.");
        }

        _process = process;

        if (_useWindowsJobObjects && OperatingSystem.IsWindows())
        {
            JobObjectHost? job = null;
            try
            {
                if (!IsProcessExitedSafe(process))
                {
                    job = new JobObjectHost();
                    job.AssignProcess(process);
                    _jobObjectHost = job;
                    job = null;
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception && IsProcessExitedSafe(process))
            {
                job?.Dispose();
                job = null;
            }
            catch
            {
                job?.Dispose();
                TryKillProcessTree(process);
                process.Dispose();
                _process = null;
                throw;
            }
        }

        _pumpCts = CancellationTokenSource.CreateLinkedTokenSource(pumpCancellationToken);
        _stdoutPumpTask = PumpStreamLinesAsync(
            process.StandardOutput,
            _stdoutWriter,
            ignoreEmptyLines: true,
            _downstreamLineFilter,
            _pumpCts.Token);
        _stderrPumpTask = PumpStreamLinesAsync(
            process.StandardError,
            _stderrWriter,
            ignoreEmptyLines: false,
            lineFilter: null,
            _pumpCts.Token);
    }

    public void ForceTerminateTree()
    {
        try
        {
            _pumpCts?.Cancel();
        }
        catch
        {
        }

        var job = Interlocked.Exchange(ref _jobObjectHost, null);
        try
        {
            job?.Dispose();
        }
        catch
        {
        }

        var proc = _process;
        if (proc is not null)
        {
            TryKillProcessTree(proc);
        }
    }

    public async Task WriteLineToStdinAsync(string line, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(line);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var process = _process ?? throw new InvalidOperationException("Downstream process has not been started.");

        await _stdinLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_inputCompleted)
            {
                throw new InvalidOperationException("Downstream standard input has already been closed.");
            }

            await process.StandardInput.WriteAsync(string.Concat(line, "\n")).ConfigureAwait(false);
            await process.StandardInput.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _stdinLock.Release();
        }
    }

    public async Task CompleteInputAsync()
    {
        if (Volatile.Read(ref _disposed) != 0 || _process is null)
        {
            return;
        }

        await _stdinLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_inputCompleted)
            {
                return;
            }

            _inputCompleted = true;
            try
            {
                _process.StandardInput.Close();
            }
            catch (ObjectDisposedException)
            {
            }
            catch (IOException)
            {
            }
        }
        finally
        {
            _stdinLock.Release();
        }
    }

    public async Task<int> WaitForExitAsync(CancellationToken ct = default)
    {
        var process = _process ?? throw new InvalidOperationException("Downstream process has not been started.");
        await process.WaitForExitAsync(ct).ConfigureAwait(false);

        if (_stdoutPumpTask is not null)
        {
            await _stdoutPumpTask.ConfigureAwait(false);
        }

        if (_stderrPumpTask is not null)
        {
            await _stderrPumpTask.ConfigureAwait(false);
        }

        return process.ExitCode;
    }

    private async Task PumpStreamLinesAsync(
        StreamReader reader,
        SynchronizedLineWriter targetWriter,
        bool ignoreEmptyLines,
        Func<string, CancellationToken, ValueTask<string?>>? lineFilter,
        CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                line = line.TrimEnd('\r');
                if (ignoreEmptyLines && string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                if (lineFilter is not null)
                {
                    line = await lineFilter(line, ct).ConfigureAwait(false);
                    if (line is null)
                    {
                        continue;
                    }
                }

                await targetWriter.WriteLineAsync(line, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (IOException)
        {
        }
        catch (Exception ex)
        {
            try
            {
                await _stderrWriter.WriteLineAsync($"AegisX.McpProxy: Downstream stream pump error: {ex.Message}", CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Ignore secondary stderr failures during shutdown.
            }
        }
    }

    private static string ResolveCommandPath(string command)
    {
        if (!OperatingSystem.IsWindows() ||
            Path.HasExtension(command) ||
            command.Contains(Path.DirectorySeparatorChar) ||
            command.Contains(Path.AltDirectorySeparatorChar) ||
            File.Exists(command))
        {
            return command;
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return command;
        }

        string[] extensions = [".exe", ".cmd", ".bat", ".com"];
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            foreach (var ext in extensions)
            {
                try
                {
                    var candidate = Path.Combine(dir, command + ext);
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch (ArgumentException)
                {
                    // Ignore malformed PATH entries.
                }
            }
        }

        return command;
    }

    private static bool IsProcessExitedSafe(System.Diagnostics.Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static void TryKillProcessTree(System.Diagnostics.Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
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
            _pumpCts?.Cancel();
        }
        catch
        {
        }

        if (_jobObjectHost is not null)
        {
            _jobObjectHost.Dispose();
            _jobObjectHost = null;
        }

        if (_process is not null)
        {
            TryKillProcessTree(_process);
        }

        if (_stdoutPumpTask is not null)
        {
            try
            {
                await _stdoutPumpTask.WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        if (_stderrPumpTask is not null)
        {
            try
            {
                await _stderrPumpTask.WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        _process?.Dispose();
        _process = null;
        _pumpCts?.Dispose();
        _pumpCts = null;
        _stdinLock.Dispose();
    }
}
