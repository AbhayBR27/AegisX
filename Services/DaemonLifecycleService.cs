using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Proxy;

namespace AegisX.Services;

public sealed record DaemonEnsureResult(
    bool IsReady,
    bool IsExternallyManaged,
    int? Pid,
    string StatusMessage,
    string? Error = null);

/// <summary>
/// Manages single-instance detection, hidden auto-start, readiness polling, crash-safe Job Object ownership,
/// and graceful shutdown for AegisX.Daemon.
/// </summary>
public sealed class DaemonLifecycleService : IDisposable
{
    private static readonly TimeSpan PipeProbeTimeout = TimeSpan.FromMilliseconds(350);
    private static readonly TimeSpan ReadinessPollInterval = TimeSpan.FromMilliseconds(150);
    private static readonly TimeSpan ReadinessTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan ExistingProcessWaitTimeout = TimeSpan.FromMilliseconds(2500);

    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly ConcurrentQueue<string> _recentOutputLines = new();

    private Process? _ownedProcess;
    private JobObjectHost? _jobObject;
    private string? _activeEndpoint;
    private bool _isExternallyManaged;
    private volatile bool _shuttingDown;
    private int _disposed;

    public void DisableAutoRestart() => _shuttingDown = true;

    public bool IsOwnedDaemonRunning
    {
        get
        {
            var proc = Volatile.Read(ref _ownedProcess);
            if (proc is null)
            {
                return false;
            }

            try
            {
                return !proc.HasExited;
            }
            catch
            {
                return false;
            }
        }
    }

    public bool IsExternallyManaged => Volatile.Read(ref _isExternallyManaged);

    public int? OwnedPid
    {
        get
        {
            var proc = Volatile.Read(ref _ownedProcess);
            if (proc is null)
            {
                return null;
            }

            try
            {
                return proc.HasExited ? null : proc.Id;
            }
            catch
            {
                return null;
            }
        }
    }

    public async Task<DaemonEnsureResult> EnsureDaemonRunningAsync(
        string? endpoint,
        bool allowSpawn = true,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (_shuttingDown)
        {
            return new DaemonEnsureResult(
                IsReady: false,
                IsExternallyManaged: false,
                Pid: null,
                StatusMessage: "Application shutting down.",
                Error: null);
        }

        string normalizedEndpoint;
        string pipeName;
        try
        {
            normalizedEndpoint = PipeEndpointHelper.NormalizeEndpoint(endpoint);
            pipeName = PipeEndpointHelper.ExtractPipeName(normalizedEndpoint);
        }
        catch (Exception ex)
        {
            return new DaemonEnsureResult(
                IsReady: false,
                IsExternallyManaged: false,
                Pid: null,
                StatusMessage: "Invalid named pipe endpoint.",
                Error: ex.Message);
        }

        await _lifecycleLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            // 1. Probe pipe first so an existing Windows Service or standalone daemon is never duplicated.
            if (await IsPipeReachableAsync(pipeName, ct).ConfigureAwait(false))
            {
                bool ownedAlive = IsOwnedProcessAliveForEndpoint(normalizedEndpoint);
                Volatile.Write(ref _isExternallyManaged, !ownedAlive);
                _activeEndpoint = normalizedEndpoint;
                return new DaemonEnsureResult(
                    IsReady: true,
                    IsExternallyManaged: !ownedAlive,
                    Pid: ownedAlive ? _ownedProcess?.Id : null,
                    StatusMessage: ownedAlive
                        ? $"Daemon running (PID {_ownedProcess?.Id})"
                        : "Connected to existing daemon instance");
            }

            // 2. If we already own a process for this endpoint and it is still alive, wait briefly or recycle if hung.
            if (_ownedProcess is not null)
            {
                if (IsOwnedProcessAlive())
                {
                    if (string.Equals(_activeEndpoint, normalizedEndpoint, StringComparison.OrdinalIgnoreCase))
                    {
                        if (await WaitForPipeReadyAsync(pipeName, _ownedProcess, TimeSpan.FromSeconds(3), ct).ConfigureAwait(false))
                        {
                            return new DaemonEnsureResult(
                                IsReady: true,
                                IsExternallyManaged: false,
                                Pid: _ownedProcess.Id,
                                StatusMessage: $"Daemon ready (PID {_ownedProcess.Id})");
                        }
                    }

                    // Endpoint changed or owned daemon stopped responding on the pipe -> clean up before respawn.
                    AegisClientLogger.Warn("DaemonLifecycle", $"Recycling non-responsive app-owned daemon (PID {_ownedProcess.Id}).");
                    TerminateOwnedProcessLocked();
                }
                else
                {
                    AegisClientLogger.Warn("DaemonLifecycle", $"App-owned daemon exited unexpectedly. {BuildOutputSummary()}");
                    CleanupOwnedHandlesLocked();
                }
            }

            // 3. Guard against startup races with another AegisX.Daemon process in the current session.
            if (HasExternalDaemonProcessInCurrentSession())
            {
                AegisClientLogger.Info("DaemonLifecycle", "Detected external AegisX.Daemon process starting up; waiting briefly for pipe.");
                var waitDeadline = Environment.TickCount64 + (long)ExistingProcessWaitTimeout.TotalMilliseconds;
                while (Environment.TickCount64 < waitDeadline && !ct.IsCancellationRequested)
                {
                    if (await IsPipeReachableAsync(pipeName, ct).ConfigureAwait(false))
                    {
                        Volatile.Write(ref _isExternallyManaged, true);
                        _activeEndpoint = normalizedEndpoint;
                        return new DaemonEnsureResult(
                            IsReady: true,
                            IsExternallyManaged: true,
                            Pid: null,
                            StatusMessage: "Connected to external daemon instance");
                    }

                    await Task.Delay(ReadinessPollInterval, ct).ConfigureAwait(false);
                }

                // If an external daemon is running on another endpoint and caller asked not to spawn, report unreachable.
                if (!allowSpawn)
                {
                    return new DaemonEnsureResult(
                        IsReady: false,
                        IsExternallyManaged: true,
                        Pid: null,
                        StatusMessage: $"Daemon not listening on {normalizedEndpoint}.",
                        Error: "External daemon process detected, but pipe endpoint did not respond.");
                }
            }

            if (!allowSpawn || _shuttingDown)
            {
                return new DaemonEnsureResult(
                    IsReady: false,
                    IsExternallyManaged: false,
                    Pid: null,
                    StatusMessage: _shuttingDown ? "Application shutting down." : "Daemon is offline.",
                    Error: _shuttingDown ? null : $"Named pipe {normalizedEndpoint} is not reachable.");
            }

            // 4. Locate AegisX.Daemon binary and spawn hidden.
            var launchTarget = LocateDaemonExecutable();
            if (launchTarget is null)
            {
                const string missingErr = "Could not locate AegisX.Daemon.exe. Build backend/AegisX.Backend.sln or place AegisX.Daemon.exe beside AegisX.exe.";
                AegisClientLogger.Error("DaemonLifecycle", missingErr);
                return new DaemonEnsureResult(
                    IsReady: false,
                    IsExternallyManaged: false,
                    Pid: null,
                    StatusMessage: "Daemon executable not found",
                    Error: missingErr);
            }

            while (_recentOutputLines.TryDequeue(out _)) { }

            var startInfo = BuildStartInfo(launchTarget.Value, normalizedEndpoint);
            Process? process = null;
            JobObjectHost? jobObject = null;
            try
            {
                process = new Process
                {
                    StartInfo = startInfo,
                    EnableRaisingEvents = true
                };
                process.OutputDataReceived += (_, e) => CaptureOutputLine("out", e.Data);
                process.ErrorDataReceived += (_, e) => CaptureOutputLine("err", e.Data);

                if (!process.Start())
                {
                    process.Dispose();
                    return new DaemonEnsureResult(
                        IsReady: false,
                        IsExternallyManaged: false,
                        Pid: null,
                        StatusMessage: "Failed to start AegisX.Daemon.",
                        Error: "Process.Start returned false.");
                }

                process.BeginOutputReadLine();
                process.BeginErrorReadLine();

                try
                {
                    jobObject = new JobObjectHost();
                    jobObject.AssignProcess(process);
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or PlatformNotSupportedException)
                {
                    // Process may have exited almost immediately or OS denied nested job assignment.
                    // Continue monitoring the Process instance directly so startup failure/stderr is still surfaced cleanly.
                    AegisClientLogger.Warn("DaemonLifecycle", "Unable to assign daemon process to JobObjectHost; continuing with explicit process tracking.", ex);
                    jobObject?.Dispose();
                    jobObject = null;
                }

                _ownedProcess = process;
                _jobObject = jobObject;
                _activeEndpoint = normalizedEndpoint;
                Volatile.Write(ref _isExternallyManaged, false);

                AegisClientLogger.Info("DaemonLifecycle", $"Launched AegisX.Daemon (PID {process.Id}) from '{launchTarget.Value.Path}' for '{normalizedEndpoint}'.");

                bool ready = await WaitForPipeReadyAsync(pipeName, process, ReadinessTimeout, ct).ConfigureAwait(false);
                if (ready)
                {
                    return new DaemonEnsureResult(
                        IsReady: true,
                        IsExternallyManaged: false,
                        Pid: process.Id,
                        StatusMessage: $"Daemon running (PID {process.Id})");
                }

                string details = BuildOutputSummary();
                bool exited = SafeHasExited(process, out int? exitCode);
                string reason = exited
                    ? $"AegisX.Daemon exited during startup (code {exitCode?.ToString() ?? "unknown"}). {details}".Trim()
                    : $"Timed out after {ReadinessTimeout.TotalSeconds:0}s waiting for {normalizedEndpoint}. {details}".Trim();

                AegisClientLogger.Error("DaemonLifecycle", reason);
                TerminateOwnedProcessLocked();

                return new DaemonEnsureResult(
                    IsReady: false,
                    IsExternallyManaged: false,
                    Pid: null,
                    StatusMessage: exited ? "Daemon exited on startup" : "Daemon startup timed out",
                    Error: reason);
            }
            catch (OperationCanceledException)
            {
                TerminateOwnedProcessLocked();
                throw;
            }
            catch (Exception ex)
            {
                AegisClientLogger.Error("DaemonLifecycle", "Failed to launch AegisX.Daemon.", ex);
                TerminateOwnedProcessLocked();
                return new DaemonEnsureResult(
                    IsReady: false,
                    IsExternallyManaged: false,
                    Pid: null,
                    StatusMessage: "Daemon launch failed",
                    Error: ex.Message);
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task<bool> IsPipeReachableAsync(string pipeName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            return false;
        }

        try
        {
            using var probe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(PipeProbeTimeout);
            await probe.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);
            return probe.IsConnected;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Synchronously shuts down any daemon spawned by this UI session (leaving externally managed services untouched).
    /// Safe to invoke from MainWindow.Closed and AppDomain.ProcessExit.
    /// </summary>
    public async Task ShutdownAllSessionDaemonsAsync(AegisPipeClient? pipeClient = null)
    {
        DisableAutoRestart();

        long overallDeadline = Environment.TickCount64 + 2000;
        bool shutdownAcked = false;
        if (pipeClient is { IsConnected: true })
        {
            try
            {
                using var shutdownCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(2000));
                var ack = await pipeClient.SendDaemonShutdownAsync(shutdownCts.Token).ConfigureAwait(false);
                shutdownAcked = ack.Ok;
            }
            catch
            {
            }
        }

        int currentSession = Process.GetCurrentProcess().SessionId;
        if (!shutdownAcked && HasSessionDaemonProcess(currentSession))
        {
            int remainingBudget = (int)Math.Clamp(overallDeadline - Environment.TickCount64, 400, 2000);
            shutdownAcked = await TrySendFallbackShutdownIpcAsync(remainingBudget).ConfigureAwait(false);
        }

        long pollDeadline = shutdownAcked
            ? Math.Max(overallDeadline, Environment.TickCount64 + 350)
            : overallDeadline;
        while (Environment.TickCount64 < pollDeadline)
        {
            if (!HasSessionDaemonProcess(currentSession))
            {
                break;
            }

            await Task.Delay(35).ConfigureAwait(false);
        }

        try
        {
            var remaining = Process.GetProcessesByName("AegisX.Daemon");
            try
            {
                foreach (var proc in remaining)
                {
                    try
                    {
                        if (!proc.HasExited && proc.SessionId == currentSession)
                        {
                            AegisClientLogger.Info("DaemonLifecycle", $"Terminating remaining session AegisX.Daemon (PID {proc.Id}).");
                            proc.Kill(entireProcessTree: true);
                            proc.WaitForExit(350);
                        }
                    }
                    catch (Exception ex)
                    {
                        AegisClientLogger.Warn("DaemonLifecycle", $"Error terminating session daemon PID {proc.Id}.", ex);
                    }
                }
            }
            finally
            {
                foreach (var proc in remaining)
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("DaemonLifecycle", "Error enumerating session daemon processes during shutdown.", ex);
        }

        CleanupOwnedHandlesUnlocked();
    }

    private async Task<bool> TrySendFallbackShutdownIpcAsync(int timeoutMs = 2000)
    {
        try
        {
            var rawEndpoint = string.IsNullOrWhiteSpace(_activeEndpoint)
                ? PipeEndpointHelper.ResolveEndpoint(PipeEndpointHelper.DefaultEndpoint, scopeByUserSid: true)
                : _activeEndpoint;
            var pipeName = PipeEndpointHelper.ExtractPipeName(rawEndpoint);

            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs, 250, 2000)));
            using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(300, cts.Token).ConfigureAwait(false);

            using var ndjson = new NdjsonPipeStream(pipe, leaveOpen: false);
            var env = IpcEnvelope.Create(IpcMessageTypes.DaemonShutdown, new EmptyPayload());
            await ndjson.WriteEnvelopeAsync(env, cts.Token).ConfigureAwait(false);
            var reply = await ndjson.ReadEnvelopeAsync(cts.Token).ConfigureAwait(false);
            var ack = reply?.DeserializePayload<IpcAckResponse>();
            return ack?.Ok == true;
        }
        catch
        {
            return false;
        }
    }

    private static bool HasSessionDaemonProcess(int sessionId)
    {
        try
        {
            var procs = Process.GetProcessesByName("AegisX.Daemon");
            try
            {
                foreach (var p in procs)
                {
                    try
                    {
                        if (!p.HasExited && p.SessionId == sessionId)
                        {
                            return true;
                        }
                    }
                    catch
                    {
                    }
                }
            }
            finally
            {
                foreach (var p in procs)
                {
                    p.Dispose();
                }
            }
        }
        catch
        {
        }

        return false;
    }

    public void ShutdownOwnedDaemon()
    {
        if (Volatile.Read(ref _isExternallyManaged))
        {
            CleanupOwnedHandlesUnlocked();
            return;
        }

        if (_lifecycleLock.Wait(TimeSpan.FromMilliseconds(500)))
        {
            try
            {
                TerminateOwnedProcessLocked();
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }
        else
        {
            CleanupOwnedHandlesUnlocked();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        //ShutdownOwnedDaemon();
        _lifecycleLock.Dispose();
    }

    private async Task<bool> WaitForPipeReadyAsync(
        string pipeName,
        Process process,
        TimeSpan timeout,
        CancellationToken ct)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline && !ct.IsCancellationRequested)
        {
            if (SafeHasExited(process, out _))
            {
                // Give asynchronous output readers a brief moment to flush final stderr lines.
                await Task.Delay(75, ct).ConfigureAwait(false);
                return false;
            }

            if (await IsPipeReachableAsync(pipeName, ct).ConfigureAwait(false))
            {
                return true;
            }

            await Task.Delay(ReadinessPollInterval, ct).ConfigureAwait(false);
        }

        return false;
    }

    private bool IsOwnedProcessAlive()
    {
        if (_ownedProcess is null)
        {
            return false;
        }

        return !SafeHasExited(_ownedProcess, out _);
    }

    private bool IsOwnedProcessAliveForEndpoint(string normalizedEndpoint) =>
        IsOwnedProcessAlive() &&
        string.Equals(_activeEndpoint, normalizedEndpoint, StringComparison.OrdinalIgnoreCase);

    private void TerminateOwnedProcessLocked()
    {
        if (!Volatile.Read(ref _isExternallyManaged) && _ownedProcess is not null)
        {
            try
            {
                if (!_ownedProcess.HasExited)
                {
                    AegisClientLogger.Info("DaemonLifecycle", $"Stopping app-owned AegisX.Daemon (PID {_ownedProcess.Id}).");
                    _ownedProcess.Kill(entireProcessTree: true);
                    _ownedProcess.WaitForExit(1500);
                }
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("DaemonLifecycle", "Error terminating app-owned AegisX.Daemon.", ex);
            }
        }

        CleanupOwnedHandlesLocked();
    }

    private void CleanupOwnedHandlesLocked()
    {
        try
        {
            _jobObject?.Dispose();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("DaemonLifecycle", "Error disposing daemon JobObjectHost.", ex);
        }
        finally
        {
            _jobObject = null;
        }

        try
        {
            _ownedProcess?.Dispose();
        }
        catch
        {
        }
        finally
        {
            _ownedProcess = null;
            _activeEndpoint = null;
        }
    }

    private void CleanupOwnedHandlesUnlocked()
    {
        var job = Interlocked.Exchange(ref _jobObject, null);
        try { job?.Dispose(); } catch { }

        var proc = Interlocked.Exchange(ref _ownedProcess, null);
        try
        {
            if (!Volatile.Read(ref _isExternallyManaged) && proc is not null && !proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch { }

        try { proc?.Dispose(); } catch { }
    }

    private void CaptureOutputLine(string stream, string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        _recentOutputLines.Enqueue($"[{stream}] {line.Trim()}");
        while (_recentOutputLines.Count > 40 && _recentOutputLines.TryDequeue(out _)) { }
    }

    private string BuildOutputSummary()
    {
        var lines = _recentOutputLines.ToArray();
        return lines.Length == 0
            ? string.Empty
            : "Output: " + string.Join(" | ", lines.TakeLast(5));
    }

    private static bool SafeHasExited(Process process, out int? exitCode)
    {
        exitCode = null;
        try
        {
            if (!process.HasExited)
            {
                return false;
            }

            try
            {
                exitCode = process.ExitCode;
            }
            catch
            {
            }

            return true;
        }
        catch
        {
            return true;
        }
    }

    private static bool HasExternalDaemonProcessInCurrentSession()
    {
        try
        {
            int currentSession = Process.GetCurrentProcess().SessionId;
            var processes = Process.GetProcessesByName("AegisX.Daemon");
            try
            {
                foreach (var p in processes)
                {
                    try
                    {
                        if (!p.HasExited && p.SessionId == currentSession)
                        {
                            return true;
                        }
                    }
                    catch
                    {
                    }
                }
            }
            finally
            {
                foreach (var p in processes)
                {
                    p.Dispose();
                }
            }
        }
        catch
        {
        }

        return false;
    }

    private readonly record struct LaunchTarget(string Path, bool IsDll);

    private static LaunchTarget? LocateDaemonExecutable()
    {
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var roots = new List<string>();

        void AddDirAndAncestors(string? start)
        {
            if (string.IsNullOrWhiteSpace(start))
            {
                return;
            }

            var current = new DirectoryInfo(start);
            for (int depth = 0; current is not null && depth < 8; depth++, current = current.Parent)
            {
                if (seenDirs.Add(current.FullName))
                {
                    roots.Add(current.FullName);
                }
            }
        }

        AddDirAndAncestors(AppContext.BaseDirectory);
        AddDirAndAncestors(Environment.CurrentDirectory);

        var repoBuildCandidates = new List<string>();
        var packagedCandidates = new List<string>();

        foreach (var root in roots)
        {
            var daemonProjectDir = Path.Combine(root, "backend", "AegisX.Daemon");
            if (Directory.Exists(daemonProjectDir))
            {
#if DEBUG
                string[] configs = ["Debug", "Release"];
#else
                string[] configs = ["Release", "Debug"];
#endif
                foreach (var cfg in configs)
                {
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", cfg, "net8.0-windows", "AegisX.Daemon.exe"));
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", cfg, "net8.0-windows", "win-x64", "AegisX.Daemon.exe"));
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", cfg, "net8.0-windows", "win-arm64", "AegisX.Daemon.exe"));
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", "x64", cfg, "net8.0-windows", "AegisX.Daemon.exe"));
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", "ARM64", cfg, "net8.0-windows", "AegisX.Daemon.exe"));
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", cfg, "net8.0-windows", "AegisX.Daemon.dll"));
                    repoBuildCandidates.Add(Path.Combine(daemonProjectDir, "bin", "x64", cfg, "net8.0-windows", "AegisX.Daemon.dll"));
                }
            }

            packagedCandidates.Add(Path.Combine(root, "AegisX.Daemon.exe"));
            packagedCandidates.Add(Path.Combine(root, "daemon", "AegisX.Daemon.exe"));
            packagedCandidates.Add(Path.Combine(root, "AegisX.Daemon.dll"));
            packagedCandidates.Add(Path.Combine(root, "daemon", "AegisX.Daemon.dll"));
        }

        LaunchTarget? SelectFreshest(List<string> paths)
        {
            string? bestPath = null;
            DateTime bestWriteUtc = DateTime.MinValue;
            bool bestIsExe = false;

            foreach (var candidate in paths.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!File.Exists(candidate))
                {
                    continue;
                }

                DateTime writeUtc;
                try
                {
                    writeUtc = File.GetLastWriteTimeUtc(candidate);
                }
                catch
                {
                    writeUtc = DateTime.MinValue;
                }

                bool isExe = candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
                if (bestPath is null ||
                    writeUtc > bestWriteUtc ||
                    (writeUtc == bestWriteUtc && isExe && !bestIsExe))
                {
                    bestPath = candidate;
                    bestWriteUtc = writeUtc;
                    bestIsExe = isExe;
                }
            }

            return bestPath is null
                ? null
                : new LaunchTarget(bestPath, bestPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));
        }

        // Prefer freshly built backend\AegisX.Daemon\bin\... binaries over any older packaged/copied executable.
        return SelectFreshest(repoBuildCandidates) ?? SelectFreshest(packagedCandidates);
    }

    private static ProcessStartInfo BuildStartInfo(LaunchTarget target, string normalizedEndpoint)
    {
        var workingDir = Path.GetDirectoryName(target.Path) ?? AppContext.BaseDirectory;
        var psi = new ProcessStartInfo
        {
            FileName = target.IsDll ? "dotnet" : target.Path,
            WorkingDirectory = workingDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        if (target.IsDll)
        {
            psi.ArgumentList.Add(target.Path);
        }

        psi.ArgumentList.Add($"--AegisX:NamedPipe:Endpoint={normalizedEndpoint}");
        return psi;
    }
}
