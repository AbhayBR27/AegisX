using System.Runtime.InteropServices;
using System.Security.Cryptography;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace AegisX.Daemon.Services;

/// <summary>
/// Deploys flicker-free <c>AegisX.LaunchShim.exe</c> agent shims into <c>%LOCALAPPDATA%\AegisX\shims</c>
/// for AI CLI tools actually installed on <c>PATH</c> and prepends the shim directory idempotently to
/// <c>HKCU\Environment\Path</c> without elevation.
/// </summary>
public sealed class AgentShimService : IAgentShimService
{
    private const uint HwndBroadcast = 0xFFFF;
    private const uint WmSettingChange = 0x001A;
    private const uint SmtoAbortIfHung = 0x0002;

    internal static readonly string[] KnownCliAgentCommands =
    [
        "agy",
        "claude",
        "gemini",
        "codex",
        "aider",
        "hermes",
        "goose",
        "opencode",
        "copilot"
    ];

    private static readonly string[] PathExtensions = [".EXE", ".COM", ".CMD", ".BAT", ".PS1"];

    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private readonly ILogger<AgentShimService> _logger;
    private readonly string? _shimsDirOverride;
    private readonly string? _shimBinarySourceOverride;
    private readonly string? _pathEnvironmentOverride;
    private readonly bool _modifyUserRegistry;

    public AgentShimService(ILogger<AgentShimService> logger)
        : this(logger, shimsDirOverride: null, shimBinarySourceOverride: null, pathEnvironmentOverride: null, modifyUserRegistry: true)
    {
    }

    internal AgentShimService(
        ILogger<AgentShimService> logger,
        string? shimsDirOverride = null,
        string? shimBinarySourceOverride = null,
        string? pathEnvironmentOverride = null,
        bool modifyUserRegistry = true)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _shimsDirOverride = shimsDirOverride;
        _shimBinarySourceOverride = shimBinarySourceOverride;
        _pathEnvironmentOverride = pathEnvironmentOverride;
        _modifyUserRegistry = modifyUserRegistry;
    }

    public async Task EnsureShimsSynchronizedAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        await _syncLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var shimsDir = ResolveShimsDirectory();
            var sourceExe = !string.IsNullOrWhiteSpace(_shimBinarySourceOverride)
                ? _shimBinarySourceOverride
                : ResolveLaunchShimSourceExecutable();

            if (string.IsNullOrWhiteSpace(sourceExe) || !File.Exists(sourceExe))
            {
                _logger.LogDebug("AegisX.LaunchShim.exe source binary not found; skipping agent shim deployment.");
                return;
            }

            Directory.CreateDirectory(shimsDir);
            DeployBaseRuntimeFiles(sourceExe, shimsDir);

            var pathValue = _pathEnvironmentOverride
                ?? Environment.GetEnvironmentVariable("PATH")
                ?? string.Empty;

            var installedTools = FindInstalledKnownCliTools(pathValue, shimsDir);
            var deployedExePath = Path.Combine(shimsDir, "AegisX.LaunchShim.exe");
            var activeCopySource = File.Exists(deployedExePath) ? deployedExePath : sourceExe;

            foreach (var tool in KnownCliAgentCommands)
            {
                var shimToolPath = Path.Combine(shimsDir, $"{tool}.exe");
                if (installedTools.Contains(tool))
                {
                    CopyIfNewerSafe(activeCopySource, shimToolPath);
                }
                else
                {
                    DeleteFileIfExistsSafe(shimToolPath);
                }
            }

            if (_modifyUserRegistry && EnsurePathPrependedInUserEnvironment(shimsDir))
            {
                BroadcastEnvironmentChange();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Failed synchronizing AegisX agent shims.");
        }
        finally
        {
            _syncLock.Release();
        }
    }

    internal string ResolveShimsDirectory()
    {
        if (!string.IsNullOrWhiteSpace(_shimsDirOverride))
        {
            return NormalizeDirectory(_shimsDirOverride);
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return NormalizeDirectory(Path.Combine(localAppData, "AegisX", "shims"));
    }

    internal static HashSet<string> FindInstalledKnownCliTools(string pathEnv, string shimsDirectory)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return found;
        }

        string normalizedShimDir = NormalizeDirectory(shimsDirectory);
        var pathDirs = pathEnv
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(p => p.Trim().Trim('"'))
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(SafeNormalizeDirectory)
            .Where(p => !string.IsNullOrEmpty(p) && !string.Equals(p, normalizedShimDir, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        foreach (var tool in KnownCliAgentCommands)
        {
            foreach (var dir in pathDirs)
            {
                if (!Directory.Exists(dir))
                {
                    continue;
                }

                bool matched = false;
                foreach (var ext in PathExtensions)
                {
                    var candidate = Path.Combine(dir, tool + ext);
                    if (File.Exists(candidate))
                    {
                        found.Add(tool);
                        matched = true;
                        break;
                    }
                }

                if (matched)
                {
                    break;
                }
            }
        }

        return found;
    }

    internal static string PrependDirectoryToPathString(string? existingPath, string targetDir, out bool changed)
    {
        string normalizedTarget = NormalizeDirectory(targetDir);
        var entries = (existingPath ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(e => e.Trim().Trim('"'))
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .ToList();

        if (entries.Count > 0 &&
            string.Equals(SafeNormalizeDirectory(entries[0]), normalizedTarget, StringComparison.OrdinalIgnoreCase))
        {
            changed = false;
            return existingPath ?? string.Join(';', entries);
        }

        var filtered = entries
            .Where(e => !string.Equals(SafeNormalizeDirectory(e), normalizedTarget, StringComparison.OrdinalIgnoreCase))
            .ToList();

        filtered.Insert(0, normalizedTarget);
        changed = true;
        return string.Join(';', filtered);
    }

    private bool EnsurePathPrependedInUserEnvironment(string shimsDir)
    {
        try
        {
            using (var readOnlyKey = Registry.CurrentUser.OpenSubKey("Environment", writable: false))
            {
                if (readOnlyKey?.GetValue("Path", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string readExisting)
                {
                    _ = PrependDirectoryToPathString(readExisting, shimsDir, out bool readChanged);
                    if (!readChanged)
                    {
                        return false;
                    }
                }
            }

            using var envKey = Registry.CurrentUser.OpenSubKey("Environment", writable: true)
                ?? Registry.CurrentUser.CreateSubKey("Environment", writable: true);
            if (envKey is null)
            {
                return false;
            }

            var valueKind = RegistryValueKind.ExpandString;
            string existing = string.Empty;
            if (envKey.GetValue("Path", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string rawVal)
            {
                existing = rawVal;
                valueKind = envKey.GetValueKind("Path");
                if (valueKind != RegistryValueKind.String && valueKind != RegistryValueKind.ExpandString)
                {
                    valueKind = RegistryValueKind.ExpandString;
                }
            }

            var updated = PrependDirectoryToPathString(existing, shimsDir, out bool changed);
            if (!changed)
            {
                return false;
            }

            envKey.SetValue("Path", updated, valueKind);
            _logger.LogInformation("Prepended '{ShimsDir}' to HKCU\\Environment\\Path.", shimsDir);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to update HKCU\\Environment\\Path for agent shims.");
            return false;
        }
    }

    private static void BroadcastEnvironmentChange()
    {
        try
        {
            _ = SendMessageTimeoutW(
                (nint)HwndBroadcast,
                WmSettingChange,
                nint.Zero,
                "Environment",
                SmtoAbortIfHung,
                2000,
                out _);
        }
        catch
        {
        }
    }

    private static void DeployBaseRuntimeFiles(string sourceExe, string shimsDir)
    {
        var sourceDir = Path.GetDirectoryName(sourceExe);
        if (string.IsNullOrWhiteSpace(sourceDir) || !Directory.Exists(sourceDir))
        {
            return;
        }

        string[] coreFiles =
        [
            "AegisX.LaunchShim.exe",
            "AegisX.LaunchShim.dll",
            "AegisX.LaunchShim.runtimeconfig.json",
            "AegisX.LaunchShim.deps.json"
        ];

        foreach (var fileName in coreFiles)
        {
            var src = Path.Combine(sourceDir, fileName);
            if (File.Exists(src))
            {
                CopyIfNewerSafe(src, Path.Combine(shimsDir, fileName));
            }
        }
    }

    private static string? ResolveLaunchShimSourceExecutable()
    {
        const string exeName = "AegisX.LaunchShim.exe";
        var candidates = new List<string>();

        var direct = Path.Combine(AppContext.BaseDirectory, exeName);
        if (File.Exists(direct))
        {
            candidates.Add(Path.GetFullPath(direct));
        }

        try
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int depth = 0; depth < 8 && dir is not null; depth++, dir = dir.Parent)
            {
                var siblingRoot = Path.Combine(dir.FullName, "AegisX.LaunchShim");
                if (!Directory.Exists(siblingRoot))
                {
                    continue;
                }

                string[] probePaths =
                [
                    Path.Combine(siblingRoot, "bin", "Debug", "net8.0-windows", exeName),
                    Path.Combine(siblingRoot, "bin", "Release", "net8.0-windows", exeName),
                    Path.Combine(siblingRoot, "bin", "x64", "Debug", "net8.0-windows", exeName),
                    Path.Combine(siblingRoot, "bin", "x64", "Release", "net8.0-windows", exeName),
                    Path.Combine(siblingRoot, "bin", "ARM64", "Debug", "net8.0-windows", exeName),
                    Path.Combine(siblingRoot, "bin", "ARM64", "Release", "net8.0-windows", exeName)
                ];

                foreach (var p in probePaths)
                {
                    if (File.Exists(p))
                    {
                        candidates.Add(Path.GetFullPath(p));
                    }
                }
            }
        }
        catch
        {
        }

        return candidates
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(p => File.GetLastWriteTimeUtc(p))
            .FirstOrDefault();
    }

    private static void CopyIfNewerSafe(string sourceFile, string destFile)
    {
        try
        {
            var srcInfo = new FileInfo(sourceFile);
            if (!srcInfo.Exists)
            {
                return;
            }

            if (File.Exists(destFile))
            {
                var dstInfo = new FileInfo(destFile);
                if (dstInfo.Length == srcInfo.Length && FilesHaveIdenticalHash(sourceFile, destFile))
                {
                    return;
                }
            }

            File.Copy(sourceFile, destFile, overwrite: true);
        }
        catch
        {
            // Non-fatal if currently executing in another terminal.
        }
    }

    private static bool FilesHaveIdenticalHash(string pathA, string pathB)
    {
        try
        {
            using var streamA = File.OpenRead(pathA);
            using var streamB = File.OpenRead(pathB);
            byte[] hashA = SHA256.HashData(streamA);
            byte[] hashB = SHA256.HashData(streamB);
            return hashA.AsSpan().SequenceEqual(hashB);
        }
        catch
        {
            return false;
        }
    }

    private static void DeleteFileIfExistsSafe(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }

    private static string SafeNormalizeDirectory(string path)
    {
        try
        {
            return NormalizeDirectory(path);
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string NormalizeDirectory(string path)
    {
        var full = Path.GetFullPath(path.Trim().Trim('"'));
        return full.Length > 3
            ? full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            : full;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint SendMessageTimeoutW(
        nint hWnd,
        uint Msg,
        nint wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out nint lpdwResult);
}
