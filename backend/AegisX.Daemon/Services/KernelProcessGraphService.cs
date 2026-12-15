using System.Collections.Concurrent;
using AegisX.Daemon.Native;

namespace AegisX.Daemon.Services;

internal sealed record ProcessGraphNode(
    int Pid,
    string ProcessName,
    string? CommandLine,
    string? MainModulePath,
    DateTimeOffset StartTimeUtc,
    string? PebWorkingDirectory,
    int? ParentPid,
    IReadOnlyDictionary<string, string> ProjectEnvVars,
    IReadOnlyList<string> LoadedAiModules,
    string? WindowTitle = null);

internal sealed record ProcessLineageInfo(
    string? TerminalHost,
    string? ShellProcess,
    int? ShellPid,
    string? ShellWorkingDirectory,
    bool ShellCwdChanged = false);

/// <summary>
/// Maintains the live (PID, CreateTime) process graph from 100 ms <c>NtQuerySystemInformation</c>
/// snapshots paired with 60-second exited-shim tombstones so parent-child folding and terminal/shell
/// lineage remain intact even after transient <c>.cmd</c>/<c>.ps1</c>/<c>npx</c>/<c>uvx</c> wrappers exit.
/// </summary>
public sealed class KernelProcessGraphService
{
    private static readonly TimeSpan ShimTombstoneTtl = TimeSpan.FromSeconds(60);

    internal static readonly HashSet<string> BrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome",
        "msedge",
        "msedgewebview2",
        "firefox",
        "brave",
        "opera",
        "opera_gx",
        "vivaldi",
        "arc",
        "iexplore",
        "waterfox",
        "librewolf",
        "thorium",
        "floorp"
    };

    internal static readonly HashSet<string> ExcludedSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system",
        "idle",
        "registry",
        "smss",
        "csrss",
        "wininit",
        "services",
        "lsass",
        "svchost",
        "winlogon",
        "fontdrvhost",
        "dwm",
        "explorer",
        "runtimebroker",
        "searchhost",
        "searchindexer",
        "searchprotocolhost",
        "startmenuexperiencehost",
        "shellexperiencehost",
        "sihost",
        "taskhostw",
        "ctfmon",
        "spoolsv",
        "msmpeng",
        "nissrv",
        "securityhealthservice",
        "securityhealthsystray",
        "smartscreen",
        "audiodg",
        "wudfhost",
        "dashost",
        "dllhost",
        "backgroundtaskhost",
        "applicationframehost",
        "compattelrunner",
        "tiworker",
        "trustedinstaller",
        "wmiprvse",
        "taskmgr",
        "aegisx.daemon",
        "aegisx"
    };

    private static readonly HashSet<string> ShellNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "pwsh",
        "powershell",
        "cmd",
        "bash",
        "sh",
        "zsh",
        "wsl"
    };

    private static readonly Dictionary<string, string> TerminalHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["windowsterminal"] = "Windows Terminal",
        ["wt"] = "Windows Terminal",
        ["openconsole"] = "Windows Terminal",
        ["conhost"] = "ConHost",
        ["code"] = "VS Code",
        ["code - insiders"] = "VS Code Insiders",
        ["cursor"] = "Cursor",
        ["windsurf"] = "Windsurf",
        ["antigravity"] = "Antigravity",
        ["trae"] = "Trae",
        ["kiro"] = "Kiro",
        ["zed"] = "Zed",
        ["wezterm-gui"] = "WezTerm",
        ["alacritty"] = "Alacritty",
        ["warp"] = "Warp"
    };

    internal static readonly HashSet<string> WrapperAndShimProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "node",
        "nodejs",
        "python",
        "python3",
        "pythonw",
        "pwsh",
        "powershell",
        "uv",
        "uvx",
        "npm",
        "npm.cmd",
        "pnpm",
        "yarn",
        "bun",
        "bunx",
        "tsx",
        "ts-node",
        "pipx",
        "poetry",
        "deno",
        "go",
        "npx",
        "cmd",
        "conhost",
        "openconsole",
        "windowsterminal",
        "wt",
        "code",
        "bash",
        "sh"
    };

    private static readonly HashSet<string> DllInspectableRuntimes = new(StringComparer.OrdinalIgnoreCase)
    {
        "python",
        "python3",
        "pythonw",
        "node",
        "nodejs",
        "bun",
        "deno"
    };

    private sealed record ShimTombstone(
        int Pid,
        int? ParentPid,
        string ProcessName,
        DateTimeOffset StartTimeUtc,
        DateTimeOffset ExitedUtc,
        string? WorkingDirectory);

    private readonly ConcurrentDictionary<int, ProcessGraphNode> _processCache = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), ShimTombstone> _shimTombstones = new();
    private readonly ConcurrentDictionary<int, string?> _initialShellCwd = new();
    private volatile int[] _knownActiveAgentPids = [];

    public void UpdateActiveAgentPids(IEnumerable<int> activeAgentPids)
    {
        ArgumentNullException.ThrowIfNull(activeAgentPids);
        _knownActiveAgentPids = activeAgentPids.Where(p => p > 4).Distinct().ToArray();
    }

    public bool IsAgentSubtreeProcess(int pid) =>
        IsAgentSubtreeProcess(pid, _knownActiveAgentPids, out _);

    internal IReadOnlyList<ProcessGraphNode> CaptureLiveGraph(
        ISet<string> additionalInspectableExecutables)
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        var now = DateTimeOffset.UtcNow;
        var rawEntries = NtProcessReader.CaptureSystemProcessesSafe();
        var liveNodes = new List<ProcessGraphNode>(rawEntries.Count);
        var livePids = new HashSet<int>(rawEntries.Count);
        var rawParentMap = new Dictionary<int, (int ParentPid, string CleanName)>(rawEntries.Count);

        foreach (var raw in rawEntries)
        {
            if (raw.Pid > 4)
            {
                rawParentMap[raw.Pid] = (raw.ParentPid, NormalizeProcessName(raw.ImageName));
            }
        }

        foreach (var entry in rawEntries)
        {
            if (entry.Pid is 0 or 4 || entry.Pid == Environment.ProcessId)
            {
                continue;
            }

            var cleanName = NormalizeProcessName(entry.ImageName);
            if (string.IsNullOrWhiteSpace(cleanName) ||
                BrowserProcesses.Contains(cleanName) ||
                ExcludedSystemProcesses.Contains(cleanName))
            {
                continue;
            }

            livePids.Add(entry.Pid);
            var startUtc = entry.CreateTimeUtc != DateTimeOffset.MinValue
                ? entry.CreateTimeUtc
                : NtProcessReader.TryGetProcessStartTimeUtcSafe(entry.Pid) ?? DateTimeOffset.MinValue;

            if (_processCache.TryGetValue(entry.Pid, out var cached) &&
                string.Equals(cached.ProcessName, cleanName, StringComparison.OrdinalIgnoreCase) &&
                IsSameProcessStartTime(cached.StartTimeUtc, startUtc))
            {
                bool refreshCwd = ShellNames.Contains(cleanName) ||
                    WrapperAndShimProcesses.Contains(cleanName) ||
                    additionalInspectableExecutables.Contains(cleanName) ||
                    HasShellAncestorRaw(entry.Pid, rawParentMap) ||
                    string.Equals(cleanName, "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase);

                string? nextCwd = refreshCwd
                    ? NtProcessReader.TryReadWorkingDirectorySafe(entry.Pid) ?? cached.PebWorkingDirectory
                    : cached.PebWorkingDirectory;

                string? nextTitle = string.Equals(cleanName, "antigravity", StringComparison.OrdinalIgnoreCase) &&
                                    string.IsNullOrWhiteSpace(cached.WindowTitle)
                    ? TryReadWindowTitleSafe(entry.Pid)
                    : cached.WindowTitle;

                if ((entry.ParentPid > 0 && cached.ParentPid != entry.ParentPid) ||
                    !string.Equals(nextCwd, cached.PebWorkingDirectory, StringComparison.Ordinal) ||
                    !string.Equals(nextTitle, cached.WindowTitle, StringComparison.Ordinal))
                {
                    cached = cached with
                    {
                        ParentPid = entry.ParentPid > 0 ? entry.ParentPid : cached.ParentPid,
                        PebWorkingDirectory = nextCwd,
                        WindowTitle = nextTitle
                    };
                    _processCache[entry.Pid] = cached;
                }

                liveNodes.Add(cached);
                continue;
            }

            bool isShellDescendant = HasShellAncestorRaw(entry.Pid, rawParentMap);
            bool shouldInspectPeb =
                isShellDescendant ||
                WrapperAndShimProcesses.Contains(cleanName) ||
                additionalInspectableExecutables.Contains(cleanName) ||
                string.Equals(cleanName, "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(cleanName, "aegisx.launchshim", StringComparison.OrdinalIgnoreCase);

            string? imagePath = null;
            string? cmdLine = null;
            string? pebCwd = null;
            int? resolvedParentPid = entry.ParentPid > 0 ? entry.ParentPid : null;
            IReadOnlyDictionary<string, string> envVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            IReadOnlyList<string> aiModules = Array.Empty<string>();

            if (shouldInspectPeb)
            {
                var peb = NtProcessReader.ReadPebDetailsSafe(entry.Pid, includeEnvironment: true);
                imagePath = peb.ImagePathName;
                cmdLine = peb.CommandLine;
                pebCwd = peb.WorkingDirectory;
                envVars = peb.ProjectEnvVars;
                if (resolvedParentPid is null && peb.ParentPid is > 0)
                {
                    resolvedParentPid = peb.ParentPid;
                }

                if (DllInspectableRuntimes.Contains(cleanName))
                {
                    aiModules = ModuleInspector.DetectAiInferenceModulesSafe(entry.Pid);
                }
            }

            string? windowTitle = string.Equals(cleanName, "antigravity", StringComparison.OrdinalIgnoreCase)
                ? TryReadWindowTitleSafe(entry.Pid)
                : null;

            var node = new ProcessGraphNode(
                Pid: entry.Pid,
                ProcessName: cleanName,
                CommandLine: cmdLine,
                MainModulePath: imagePath,
                StartTimeUtc: startUtc,
                PebWorkingDirectory: pebCwd,
                ParentPid: resolvedParentPid,
                ProjectEnvVars: envVars,
                LoadedAiModules: aiModules,
                WindowTitle: windowTitle);

            if (ShellNames.Contains(cleanName))
            {
                _initialShellCwd[entry.Pid] = pebCwd;
            }

            _processCache[entry.Pid] = node;
            liveNodes.Add(node);
        }

        PruneAndRecordTombstones(livePids, now);
        return liveNodes;
    }

    internal void SyncSimulatedGraph(IReadOnlyList<ProcessGraphNode> liveNodes, DateTimeOffset nowUtc)
    {
        var livePids = new HashSet<int>(liveNodes.Count);
        foreach (var node in liveNodes)
        {
            livePids.Add(node.Pid);
            if (ShellNames.Contains(node.ProcessName))
            {
                _initialShellCwd.TryAdd(node.Pid, node.PebWorkingDirectory);
            }
            _processCache[node.Pid] = node;
        }

        PruneAndRecordTombstones(livePids, nowUtc);
    }

    private void PruneAndRecordTombstones(HashSet<int> livePids, DateTimeOffset now)
    {
        // Convert newly exited wrappers/shells into 60-second tombstones so parent-child lineage stays unbroken.
        foreach (var cachedPid in _processCache.Keys)
        {
            if (livePids.Contains(cachedPid))
            {
                continue;
            }

            _initialShellCwd.TryRemove(cachedPid, out _);

            if (_processCache.TryRemove(cachedPid, out var exited) &&
                (IsShimOrShellNode(exited.ProcessName, exited.MainModulePath) || exited.ParentPid is > 0))
            {
                long ticks = GetCreateTimeTicks(exited.StartTimeUtc);
                _shimTombstones[(exited.Pid, ticks)] = new ShimTombstone(
                    Pid: exited.Pid,
                    ParentPid: exited.ParentPid,
                    ProcessName: exited.ProcessName,
                    StartTimeUtc: exited.StartTimeUtc,
                    ExitedUtc: now,
                    WorkingDirectory: exited.PebWorkingDirectory);
            }
        }

        foreach (var kvp in _shimTombstones)
        {
            if ((now - kvp.Value.ExitedUtc) > ShimTombstoneTtl)
            {
                _shimTombstones.TryRemove(kvp.Key, out _);
            }
        }
    }

    internal void EvictPid(int pid)
    {
        _initialShellCwd.TryRemove(pid, out _);

        if (_processCache.TryRemove(pid, out var exited) &&
            (IsShimOrShellNode(exited.ProcessName, exited.MainModulePath) || exited.ParentPid is > 0))
        {
            long ticks = GetCreateTimeTicks(exited.StartTimeUtc);
            _shimTombstones[(exited.Pid, ticks)] = new ShimTombstone(
                Pid: exited.Pid,
                ParentPid: exited.ParentPid,
                ProcessName: exited.ProcessName,
                StartTimeUtc: exited.StartTimeUtc,
                ExitedUtc: DateTimeOffset.UtcNow,
                WorkingDirectory: exited.PebWorkingDirectory);
        }
    }

    private static long GetCreateTimeTicks(DateTimeOffset utc) =>
        utc == DateTimeOffset.MinValue ? 0L : utc.UtcTicks;

    private ShimTombstone? TryFindMatchingTombstone(int pid, DateTimeOffset childStartTimeUtc)
    {
        ShimTombstone? best = null;
        foreach (var kvp in _shimTombstones)
        {
            if (kvp.Key.Pid != pid)
            {
                continue;
            }

            var tomb = kvp.Value;
            if (childStartTimeUtc != DateTimeOffset.MinValue &&
                tomb.StartTimeUtc != DateTimeOffset.MinValue &&
                tomb.StartTimeUtc > childStartTimeUtc.AddSeconds(5))
            {
                continue;
            }

            if (best is null || tomb.StartTimeUtc > best.StartTimeUtc || tomb.ExitedUtc > best.ExitedUtc)
            {
                best = tomb;
            }
        }

        return best;
    }

    public bool IsAgentSubtreeProcess(
        int pid,
        IReadOnlyCollection<int> activeAgentPids,
        out int matchedRootAgentPid,
        IReadOnlyDictionary<int, int>? liveParentByPid = null,
        int? initialParentPidHint = null)
    {
        matchedRootAgentPid = 0;
        if (pid <= 4 || activeAgentPids is null || activeAgentPids.Count == 0)
        {
            return false;
        }

        var activeSet = activeAgentPids as HashSet<int> ?? new HashSet<int>(activeAgentPids);
        if (activeSet.Contains(pid))
        {
            matchedRootAgentPid = pid;
            return true;
        }

        var visited = new HashSet<int> { pid };
        int current = pid;
        DateTimeOffset currentStart = _processCache.TryGetValue(pid, out var selfNode)
            ? selfNode.StartTimeUtc
            : DateTimeOffset.MinValue;

        for (int depth = 0; depth < 16; depth++)
        {
            int? nextParent = null;

            if (_processCache.TryGetValue(current, out var cached))
            {
                nextParent = cached.ParentPid;
                if (currentStart == DateTimeOffset.MinValue)
                {
                    currentStart = cached.StartTimeUtc;
                }
            }

            if (nextParent is not > 0 && liveParentByPid is not null && liveParentByPid.TryGetValue(current, out int liveParent) && liveParent > 0)
            {
                nextParent = liveParent;
            }

            if (nextParent is not > 0 && TryFindMatchingTombstone(current, currentStart) is { } currentTomb && currentTomb.ParentPid is > 0)
            {
                nextParent = currentTomb.ParentPid;
            }

            if (nextParent is not > 0 && depth == 0 && initialParentPidHint is > 0)
            {
                nextParent = initialParentPidHint;
            }

            if (nextParent is not > 0 && OperatingSystem.IsWindows())
            {
                var onDemand = NtProcessReader.TryReadLiveProcessAncestorInfo(current);
                if (onDemand is not null)
                {
                    nextParent = onDemand.ParentPid;
                    if (currentStart == DateTimeOffset.MinValue)
                    {
                        currentStart = onDemand.CreateTimeUtc;
                    }
                }
            }

            if (nextParent is not > 4 || !visited.Add(nextParent.Value))
            {
                break;
            }

            int p = nextParent.Value;
            if (activeSet.Contains(p))
            {
                matchedRootAgentPid = p;
                return true;
            }

            string? pName = null;
            DateTimeOffset pStart = DateTimeOffset.MinValue;

            if (_processCache.TryGetValue(p, out var parentNode))
            {
                pName = parentNode.ProcessName;
                pStart = parentNode.StartTimeUtc;
            }
            else if (TryFindMatchingTombstone(p, currentStart) is { } parentTomb)
            {
                pName = parentTomb.ProcessName;
                pStart = parentTomb.StartTimeUtc;
            }
            else if (OperatingSystem.IsWindows())
            {
                var onDemandParent = NtProcessReader.TryReadLiveProcessAncestorInfo(p);
                if (onDemandParent is not null)
                {
                    pName = onDemandParent.ProcessName;
                    pStart = onDemandParent.CreateTimeUtc;
                }
            }

            if (!string.IsNullOrWhiteSpace(pName))
            {
                var normalized = NormalizeProcessName(pName);
                // Stop walking once we hit Windows Terminal / ConHost / Explorer unless that host itself is the active agent PID.
                if (string.Equals(normalized, "explorer", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(normalized, "windowsterminal", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(normalized, "wt", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(normalized, "openconsole", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(normalized, "conhost", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
            }

            current = p;
            currentStart = pStart;
        }

        return false;
    }

    internal int? TryResolveNextParentPid(
        int pid,
        IReadOnlyDictionary<int, int> liveParentByPid,
        DateTimeOffset childStartTimeUtc)
    {
        if (liveParentByPid.TryGetValue(pid, out int parentPid) && parentPid > 0)
        {
            return parentPid;
        }

        var tomb = TryFindMatchingTombstone(pid, childStartTimeUtc);
        if (tomb?.ParentPid is > 0)
        {
            return tomb.ParentPid.Value;
        }

        return null;
    }

    internal ProcessLineageInfo ResolveTerminalAndShellLineage(
        int rootPid,
        IReadOnlyDictionary<int, ProcessGraphNode> liveByPid,
        IReadOnlyDictionary<int, int> liveParentByPid,
        bool refreshLivePeb = true)
    {
        string? terminalHost = null;
        string? shellProcess = null;
        int? shellPid = null;
        string? shellWorkingDir = null;
        bool shellFromTombstone = false;
        bool shellCwdChanged = false;

        DateTimeOffset currentStart = liveByPid.TryGetValue(rootPid, out var selfNode)
            ? selfNode.StartTimeUtc
            : DateTimeOffset.MinValue;

        var visited = new HashSet<int> { rootPid };
        int current = rootPid;

        for (int depth = 0; depth < 16; depth++)
        {
            int? nextParent = TryResolveNextParentPid(current, liveParentByPid, currentStart);
            if (nextParent is not > 0 || !visited.Add(nextParent.Value))
            {
                break;
            }

            int p = nextParent.Value;
            string? pName = null;
            string? pCwd = null;
            DateTimeOffset pStart = DateTimeOffset.MinValue;
            bool isLiveParent = false;

            if (liveByPid.TryGetValue(p, out var liveParent))
            {
                isLiveParent = true;
                pName = liveParent.ProcessName;
                pCwd = liveParent.PebWorkingDirectory;
                pStart = liveParent.StartTimeUtc;
            }
            else if (TryFindMatchingTombstone(p, currentStart) is { } tomb)
            {
                pName = tomb.ProcessName;
                pCwd = tomb.WorkingDirectory;
                pStart = tomb.StartTimeUtc;
            }

            if (!string.IsNullOrWhiteSpace(pName))
            {
                var normalized = NormalizeProcessName(pName);
                if (ShellNames.Contains(normalized))
                {
                    bool isInteractiveShell = !string.Equals(normalized, "cmd", StringComparison.OrdinalIgnoreCase);
                    bool currentShellIsTransientCmd = string.Equals(shellProcess, "cmd", StringComparison.OrdinalIgnoreCase);
                    bool shouldTakeShell =
                        shellProcess is null ||
                        (currentShellIsTransientCmd && (isInteractiveShell || (string.IsNullOrWhiteSpace(shellWorkingDir) && !string.IsNullOrWhiteSpace(pCwd)))) ||
                        (shellFromTombstone && isLiveParent && string.IsNullOrWhiteSpace(shellWorkingDir));

                    if (shouldTakeShell)
                    {
                        shellProcess = normalized;
                        shellPid = p;
                        shellWorkingDir = pCwd;
                        shellFromTombstone = !isLiveParent;

                        // Refresh live shell CWD because shells mutate CurrentDirectory via `cd` after startup.
                        if (refreshLivePeb && OperatingSystem.IsWindows() && isLiveParent)
                        {
                            shellWorkingDir = NtProcessReader.TryReadWorkingDirectorySafe(p) ?? shellWorkingDir;
                        }

                        if (isLiveParent &&
                            _initialShellCwd.TryGetValue(p, out var initialCwd) &&
                            !string.IsNullOrWhiteSpace(shellWorkingDir) &&
                            !string.Equals(initialCwd, shellWorkingDir, StringComparison.OrdinalIgnoreCase))
                        {
                            shellCwdChanged = true;
                        }
                    }

                    // Once an interactive tab shell (pwsh/powershell/bash/zsh/sh) is found, continue up ONLY to capture TerminalHost,
                    // never inheriting working directory from WindowsTerminal.exe or explorer.exe.
                    if (isInteractiveShell)
                    {
                        shellFromTombstone = false;
                    }
                }

                if (terminalHost is null && TerminalHosts.TryGetValue(normalized, out var hostLabel))
                {
                    terminalHost = hostLabel;
                }

                // Never walk past explorer.exe into shellbags/desktop parents.
                if (string.Equals(normalized, "explorer", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
            }

            current = p;
            currentStart = pStart;
        }

        return new ProcessLineageInfo(terminalHost, shellProcess, shellPid, shellWorkingDir, shellCwdChanged);
    }

    private static string? TryReadWindowTitleSafe(int pid)
    {
        try
        {
            using var proc = System.Diagnostics.Process.GetProcessById(pid);
            var title = proc.MainWindowTitle;
            return string.IsNullOrWhiteSpace(title) ? null : title.Trim();
        }
        catch
        {
            return null;
        }
    }

    internal static string NormalizeProcessName(string? processName)
    {
        var trimmed = (processName ?? string.Empty).Trim();
        if (trimmed.Contains('\\') || trimmed.Contains('/'))
        {
            trimmed = Path.GetFileName(trimmed);
        }

        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed[..^4]
            : trimmed;
    }

    private static bool IsShimOrShellNode(string cleanName, string? mainModulePath) =>
        IsShimOrShellName(cleanName) || IsAegisShimExecutablePath(mainModulePath);

    internal static bool IsAegisShimExecutablePath(string? modulePath)
    {
        if (string.IsNullOrWhiteSpace(modulePath))
        {
            return false;
        }

        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                return false;
            }

            var shimsDir = Path.GetFullPath(Path.Combine(localAppData, "AegisX", "shims"));
            var prefix = shimsDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) +
                Path.DirectorySeparatorChar;
            var full = Path.GetFullPath(modulePath.Trim().Trim('"'));
            return full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsShimOrShellName(string cleanName) =>
        ShellNames.Contains(cleanName) ||
        WrapperAndShimProcesses.Contains(cleanName) ||
        cleanName.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) ||
        cleanName.EndsWith(".bat", StringComparison.OrdinalIgnoreCase);

    private static bool IsSameProcessStartTime(DateTimeOffset a, DateTimeOffset b)
    {
        if (a == DateTimeOffset.MinValue || b == DateTimeOffset.MinValue)
        {
            return true;
        }

        return Math.Abs((a - b).TotalMilliseconds) <= 50;
    }

    private bool HasShellAncestorRaw(int pid, IReadOnlyDictionary<int, (int ParentPid, string CleanName)> rawParentMap)
    {
        int current = pid;
        var visited = new HashSet<int> { pid };

        for (int depth = 0; depth < 10; depth++)
        {
            int parentPid = 0;
            if (rawParentMap.TryGetValue(current, out var info))
            {
                parentPid = info.ParentPid;
            }
            else if (TryFindMatchingTombstone(current, DateTimeOffset.MinValue) is { } tomb && tomb.ParentPid is > 0)
            {
                parentPid = tomb.ParentPid.Value;
            }

            if (parentPid <= 4 || !visited.Add(parentPid))
            {
                return false;
            }

            if (rawParentMap.TryGetValue(parentPid, out var parentInfo) && ShellNames.Contains(parentInfo.CleanName))
            {
                return true;
            }

            if (TryFindMatchingTombstone(parentPid, DateTimeOffset.MinValue) is { } parentTomb &&
                ShellNames.Contains(NormalizeProcessName(parentTomb.ProcessName)))
            {
                return true;
            }

            current = parentPid;
        }

        return false;
    }
}
