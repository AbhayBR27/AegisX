using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using AegisX.Daemon.Contracts;
using AegisX.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;

namespace AegisX.Daemon.Ipc;

public enum PipeCallerTrustLevel
{
    Untrusted = 0,
    TrustedEnforcement = 1,
    TrustedControl = 2
}

public sealed record PipeCallerIdentity(
    int Pid,
    DateTimeOffset CreateTimeUtc,
    string ExecutablePath,
    string ExecutableName,
    bool IsRestrictedToken,
    PipeCallerTrustLevel TrustLevel,
    string Reason);

public interface IPipeCallerVerifier
{
    PipeCallerIdentity VerifyClient(SafePipeHandle pipeHandle);
}

/// <summary>
/// Verifies Named Pipe IPC callers once per accepted connection via <c>GetNamedPipeClientProcessId</c>,
/// <c>QueryFullProcessImageNameW</c>, <c>GetProcessTimes</c>, and restricted-token inspection,
/// caching identities by <c>(Pid, CreateTimeUtc)</c> with zero per-message or disk-hashing overhead.
/// </summary>
public sealed class NamedPipeCallerVerifier : IPipeCallerVerifier
{
    private const int MaxCacheEntries = 512;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenGroupsClass = 2;

    private static readonly SecurityIdentifier RestrictedSid = new(WellKnownSidType.RestrictedCodeSid, null);

    private static readonly HashSet<string> EnforcementAllowedRoutes = new(StringComparer.Ordinal)
    {
        IpcMessageTypes.ProxyRegister,
        IpcMessageTypes.ProxyHeartbeat,
        IpcMessageTypes.ProxyUnregister,
        IpcMessageTypes.ToolEvaluate,
        IpcMessageTypes.PolicyEvaluateHook,
        IpcMessageTypes.CliGuardPreLaunch,
        IpcMessageTypes.CliGuardGetMode
    };

    private static readonly HashSet<string> TrustedControlNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "aegisx.exe",
        "aegisx.daemon.exe"
    };

    private static readonly HashSet<string> TrustedEnforcementNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "aegisx.hookbridge.exe",
        "aegisx.mcpproxy.exe",
        "aegisx.launchshim.exe"
    };

    private readonly ConcurrentDictionary<(int Pid, long CreateTicks), PipeCallerIdentity> _cache = new();
    private readonly IReadOnlyList<string> _trustedControlRoots;
    private readonly IReadOnlyList<string> _trustedEnforcementRoots;
    private readonly string _shimRootDir;
    private readonly Func<SafePipeHandle, int?>? _clientPidResolverOverride;
    private readonly Func<int, (string ExecutablePath, DateTimeOffset CreateTimeUtc, bool IsRestricted)?>? _processProbeOverride;
    private readonly ILogger<NamedPipeCallerVerifier> _logger;

    public NamedPipeCallerVerifier(
        ILogger<NamedPipeCallerVerifier>? logger = null,
        IEnumerable<string>? extraTrustedRoots = null,
        string? shimRootDirectoryOverride = null,
        Func<SafePipeHandle, int?>? clientPidResolverOverride = null,
        Func<int, (string ExecutablePath, DateTimeOffset CreateTimeUtc, bool IsRestricted)?>? processProbeOverride = null)
    {
        _logger = logger ?? NullLogger<NamedPipeCallerVerifier>.Instance;
        _clientPidResolverOverride = clientPidResolverOverride;
        _processProbeOverride = processProbeOverride;

        var stateBin = NormalizeDirPrefix(Path.Combine(DaemonCleanExitState.ResolveStateDirectory(), "bin"));
        _shimRootDir = NormalizeDirPrefix(shimRootDirectoryOverride
            ?? Path.Combine(DaemonCleanExitState.ResolveStateDirectory(), "shims"));

        var controlRoots = new List<string>();
        var enforcementRoots = new List<string>();

        AddDirIfValid(controlRoots, AppContext.BaseDirectory);
        AddDirIfValid(enforcementRoots, AppContext.BaseDirectory);

        if (!string.IsNullOrWhiteSpace(Environment.ProcessPath))
        {
            var procDir = Path.GetDirectoryName(Environment.ProcessPath);
            AddDirIfValid(controlRoots, procDir);
            AddDirIfValid(enforcementRoots, procDir);
        }

        AddDirIfValid(controlRoots, stateBin);
        AddDirIfValid(enforcementRoots, stateBin);
        AddDirIfValid(enforcementRoots, _shimRootDir);

        // Recognize AegisX solution / install parent root so Debug UI (AegisX\bin\x64\Debug\...)
        // and Debug backend tools (AegisX\backend\AegisX.*\bin\...) verify seamlessly on developer PCs.
        var solutionOrInstallRoot = TryFindAegisSolutionOrInstallRoot(AppContext.BaseDirectory);
        if (!string.IsNullOrWhiteSpace(solutionOrInstallRoot))
        {
            AddDirIfValid(controlRoots, Path.Combine(solutionOrInstallRoot, "bin"));
            AddDirIfValid(controlRoots, Path.Combine(solutionOrInstallRoot, "backend", "AegisX.Daemon", "bin"));
            AddDirIfValid(enforcementRoots, Path.Combine(solutionOrInstallRoot, "backend", "AegisX.McpProxy", "bin"));
            AddDirIfValid(enforcementRoots, Path.Combine(solutionOrInstallRoot, "backend", "AegisX.HookBridge", "bin"));
            AddDirIfValid(enforcementRoots, Path.Combine(solutionOrInstallRoot, "backend", "AegisX.LaunchShim", "bin"));
            AddDirIfValid(controlRoots, solutionOrInstallRoot);
            AddDirIfValid(enforcementRoots, solutionOrInstallRoot);
        }

        if (extraTrustedRoots is not null)
        {
            foreach (var extra in extraTrustedRoots)
            {
                AddDirIfValid(controlRoots, extra);
                AddDirIfValid(enforcementRoots, extra);
            }
        }

        _trustedControlRoots = controlRoots.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        _trustedEnforcementRoots = enforcementRoots.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool IsRouteAuthorized(PipeCallerTrustLevel trustLevel, string messageType) =>
        trustLevel switch
        {
            PipeCallerTrustLevel.TrustedControl => true,
            PipeCallerTrustLevel.TrustedEnforcement => EnforcementAllowedRoutes.Contains(messageType),
            _ => false
        };

    public PipeCallerIdentity VerifyClient(SafePipeHandle pipeHandle)
    {
        if (pipeHandle is null || pipeHandle.IsInvalid || pipeHandle.IsClosed)
        {
            return new PipeCallerIdentity(0, DateTimeOffset.MinValue, string.Empty, string.Empty, false, PipeCallerTrustLevel.Untrusted, "Invalid pipe handle.");
        }

        int? pid = ResolveClientPid(pipeHandle);
        if (pid is null or <= 4)
        {
            return new PipeCallerIdentity(pid ?? 0, DateTimeOffset.MinValue, string.Empty, string.Empty, false, PipeCallerTrustLevel.Untrusted, "GetNamedPipeClientProcessId failed.");
        }

        var probe = ProbeProcess(pid.Value);
        if (probe is null)
        {
            return new PipeCallerIdentity(pid.Value, DateTimeOffset.MinValue, string.Empty, string.Empty, false, PipeCallerTrustLevel.Untrusted, "Process exited or image could not be queried.");
        }

        var key = (pid.Value, probe.Value.CreateTimeUtc.UtcTicks);
        if (_cache.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var classified = ClassifyCaller(pid.Value, probe.Value.ExecutablePath, probe.Value.CreateTimeUtc, probe.Value.IsRestricted);

        if (_cache.Count >= MaxCacheEntries)
        {
            _cache.Clear();
        }

        _cache[key] = classified;
        return classified;
    }

    internal PipeCallerIdentity ClassifyCaller(
        int pid,
        string executablePath,
        DateTimeOffset createTimeUtc,
        bool isRestrictedToken)
    {
        var normalizedExe = NormalizeExecutablePath(executablePath);
        var exeName = Path.GetFileName(normalizedExe);

        if (pid == Environment.ProcessId && !isRestrictedToken && _processProbeOverride is null)
        {
            return new PipeCallerIdentity(pid, createTimeUtc, normalizedExe, exeName, false, PipeCallerTrustLevel.TrustedControl, "In-process control self-connection.");
        }

        if (string.IsNullOrEmpty(normalizedExe))
        {
            return new PipeCallerIdentity(pid, createTimeUtc, string.Empty, string.Empty, isRestrictedToken, PipeCallerTrustLevel.Untrusted, "Missing caller executable path.");
        }

        // Deployed <tool>.exe shims running directly inside %LOCALAPPDATA%\AegisX\shims\ (ACL-protected against S-1-5-12 writes).
        if (!string.IsNullOrEmpty(_shimRootDir))
        {
            var parentDir = NormalizeDirPrefix(Path.GetDirectoryName(normalizedExe));
            if (string.Equals(parentDir, _shimRootDir, StringComparison.OrdinalIgnoreCase) &&
                exeName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return new PipeCallerIdentity(pid, createTimeUtc, normalizedExe, exeName, isRestrictedToken, PipeCallerTrustLevel.TrustedEnforcement, "Verified AegisX shim binary.");
            }
        }

        if (TrustedEnforcementNames.Contains(exeName) && IsUnderAnyRoot(normalizedExe, _trustedEnforcementRoots))
        {
            return new PipeCallerIdentity(pid, createTimeUtc, normalizedExe, exeName, isRestrictedToken, PipeCallerTrustLevel.TrustedEnforcement, "Verified AegisX enforcement binary.");
        }

        if (TrustedControlNames.Contains(exeName) && !isRestrictedToken && IsUnderAnyRoot(normalizedExe, _trustedControlRoots))
        {
            return new PipeCallerIdentity(pid, createTimeUtc, normalizedExe, exeName, false, PipeCallerTrustLevel.TrustedControl, "Verified AegisX control binary.");
        }

        // In-process test runner (testhost.exe / dotnet.exe) only when PID matches this process itself and no restricted token.
        if (pid == Environment.ProcessId && !isRestrictedToken)
        {
            return new PipeCallerIdentity(pid, createTimeUtc, normalizedExe, exeName, false, PipeCallerTrustLevel.TrustedControl, "In-process test host.");
        }

        return new PipeCallerIdentity(
            pid,
            createTimeUtc,
            normalizedExe,
            exeName,
            isRestrictedToken,
            PipeCallerTrustLevel.Untrusted,
            isRestrictedToken
                ? $"Caller '{exeName}' running with S-1-5-12 restricted token is untrusted for control."
                : $"Untrusted executable '{normalizedExe}'.");
    }

    private int? ResolveClientPid(SafePipeHandle pipeHandle)
    {
        if (_clientPidResolverOverride is not null)
        {
            return _clientPidResolverOverride(pipeHandle);
        }

        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            return GetNamedPipeClientProcessId(pipeHandle, out uint clientPid) ? unchecked((int)clientPid) : null;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "GetNamedPipeClientProcessId failed during handshake.");
            return null;
        }
    }

    private (string ExecutablePath, DateTimeOffset CreateTimeUtc, bool IsRestricted)? ProbeProcess(int pid)
    {
        if (_processProbeOverride is not null)
        {
            return _processProbeOverride(pid);
        }

        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return null;
        }

        nint hProcess = nint.Zero;
        try
        {
            hProcess = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
            if (hProcess == nint.Zero)
            {
                return null;
            }

            var pathBuf = new char[1024];
            uint size = (uint)pathBuf.Length;
            if (!QueryFullProcessImageNameW(hProcess, 0, pathBuf, ref size) || size == 0)
            {
                return null;
            }

            string exePath = new(pathBuf, 0, (int)size);
            DateTimeOffset createUtc = DateTimeOffset.MinValue;
            if (GetProcessTimes(hProcess, out long creationFt, out _, out _, out _) && creationFt > 0)
            {
                createUtc = DateTimeOffset.FromFileTime(creationFt);
            }

            bool restricted = IsProcessHandleTokenRestricted(hProcess);
            return (exePath, createUtc, restricted);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed probing IPC caller process PID {Pid}.", pid);
            return null;
        }
        finally
        {
            if (hProcess != nint.Zero)
            {
                CloseHandle(hProcess);
            }
        }
    }

    private static bool IsProcessHandleTokenRestricted(nint hProcess)
    {
        nint hToken = nint.Zero;
        nint buffer = nint.Zero;
        try
        {
            if (!OpenProcessToken(hProcess, TokenQuery, out hToken) || hToken == nint.Zero)
            {
                return false;
            }

            if (IsTokenRestricted(hToken))
            {
                return true;
            }

            _ = GetTokenInformation(hToken, TokenGroupsClass, nint.Zero, 0, out uint needed);
            if (needed == 0 || needed > 64 * 1024)
            {
                return false;
            }

            buffer = Marshal.AllocHGlobal((int)needed);
            if (!GetTokenInformation(hToken, TokenGroupsClass, buffer, needed, out _))
            {
                return false;
            }

            int groupCount = Marshal.ReadInt32(buffer);
            int offset = IntPtr.Size;
            int structSize = IntPtr.Size * 2;
            for (int i = 0; i < groupCount; i++)
            {
                nint sidPtr = Marshal.ReadIntPtr(buffer, offset + (i * structSize));
                if (sidPtr == nint.Zero)
                {
                    continue;
                }

                var sid = new SecurityIdentifier(sidPtr);
                if (sid.Equals(RestrictedSid))
                {
                    return true;
                }
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (buffer != nint.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }

            if (hToken != nint.Zero)
            {
                CloseHandle(hToken);
            }
        }
    }

    private static string? TryFindAegisSolutionOrInstallRoot(string startDir)
    {
        try
        {
            var cur = new DirectoryInfo(startDir);
            for (int depth = 0; cur is not null && depth < 8; depth++, cur = cur.Parent)
            {
                if (File.Exists(Path.Combine(cur.FullName, "AegisX.sln")) ||
                    (File.Exists(Path.Combine(cur.FullName, "AegisX.exe")) && File.Exists(Path.Combine(cur.FullName, "AegisX.Daemon.exe"))))
                {
                    return cur.FullName;
                }
            }
        }
        catch
        {
        }

        return null;
    }

    private static void AddDirIfValid(List<string> roots, string? dir)
    {
        var normalized = NormalizeDirPrefix(dir);
        if (!string.IsNullOrEmpty(normalized))
        {
            roots.Add(normalized);
        }
    }

    private static string NormalizeDirPrefix(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir))
        {
            return string.Empty;
        }

        try
        {
            return Path.GetFullPath(dir.Trim()).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string NormalizeExecutablePath(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return string.Empty;
        }

        try
        {
            return Path.GetFullPath(exePath.Trim());
        }
        catch
        {
            return exePath.Trim();
        }
    }

    private static bool IsUnderAnyRoot(string normalizedFilePath, IReadOnlyList<string> roots)
    {
        foreach (var root in roots)
        {
            if (normalizedFilePath.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle Pipe, out uint ClientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        nint hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        nint hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        nint ProcessHandle,
        uint DesiredAccess,
        out nint TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsTokenRestricted(nint TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        nint TokenHandle,
        int TokenInformationClass,
        nint TokenInformation,
        uint TokenInformationLength,
        out uint ReturnLength);
}
