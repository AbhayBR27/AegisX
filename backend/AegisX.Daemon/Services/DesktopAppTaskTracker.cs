using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using AegisX.Daemon.Native;
using AegisX.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisX.Daemon.Services;

internal sealed record DesktopTaskAttribution(
    string HostAppName,
    string InnerTaskAgent,
    string? ProjectPath,
    string? ActiveTaskName,
    string AttributionSource,
    DateTimeOffset ObservedUtc);

/// <summary>
/// Tracks desktop AI app task workspaces (Claude Desktop Code/Cowork, Codex Desktop / ChatGPT App,
/// and Antigravity App Agent Manager) via real-time <see cref="FileSystemWatcher"/> events paired with
/// defensive fast metadata parsing and strict <see cref="ProjectAttributionEngine.IsNonProjectPath"/> filtering.
/// </summary>
public sealed class DesktopAppTaskTracker : IDisposable
{
    internal const string AppKindClaudeDesktop = "claude-desktop";
    internal const string AppKindCodexDesktop = "codex-desktop";
    internal const string AppKindAntigravityApp = "antigravity-app";
    internal const string AppKindCursorIde = "cursor-ide";
    internal const string AppKindWindsurfIde = "windsurf-ide";
    internal const string AppKindVsCodeIde = "vscode-ide";
    internal const string AppKindGenericDesktop = "generic-desktop";

    internal static string? MapBinaryToAppKind(string cleanName) => cleanName.ToLowerInvariant() switch
    {
        "claude" => AppKindClaudeDesktop,
        "codex" or "chatgpt" => AppKindCodexDesktop,
        "antigravity" or "antigravityide" => AppKindAntigravityApp,
        "cursor" => AppKindCursorIde,
        "windsurf" => AppKindWindsurfIde,
        "code" or "code - insiders" => AppKindVsCodeIde,
        "lmstudio" or "lm studio" or "ollama app" or "jan" or "anythingllm" or "anythingllm desktop" or "msty" or "cherry studio" or "cherrystudio"
            => AppKindGenericDesktop,
        _ => null
    };

    private const int MaxReadBytes = 96 * 1024;
    private static readonly TimeSpan SyntheticTestFreshnessWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan WatcherDebounce = TimeSpan.FromMilliseconds(25);

    private static readonly string[] WorkspaceJsonKeys =
    [
        "cwd",
        "workspacePath",
        "workspace_path",
        "projectPath",
        "project_path",
        "workingDirectory",
        "working_directory",
        "folderPath",
        "folder_path",
        "selectedFolder",
        "selected_folder",
        "folder",
        "workspace"
    ];

    private static readonly string[] WorkspaceArrayJsonKeys =
    [
        "userSelectedFolders",
        "selectedFolders",
        "workspaceFolders",
        "folders"
    ];

    private static readonly string[] TaskTitleJsonKeys =
    [
        "taskTitle",
        "taskName",
        "title",
        "summary",
        "name"
    ];

    internal sealed record WatchedRootSpec(
        string AppKind,
        string BaseDirectory,
        string Filter = "*.*");

    private sealed record CachedSessionMatch(
        string InnerTaskAgent,
        string ProjectPath,
        string? ActiveTaskName,
        DateTimeOffset FileWriteUtc);

    private readonly ILogger<DesktopAppTaskTracker> _logger;
    private readonly IReadOnlyList<WatchedRootSpec> _staticSpecs;
    private readonly bool _enableDynamicPackageDiscovery;
    private readonly object _watcherGate = new();
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _dirtySinceUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, CachedSessionMatch?> _latestByKind = new(StringComparer.OrdinalIgnoreCase);

    private Timer? _debounceTimer;
    private volatile bool _hasPendingNotification;
    private int _disposed;

    public DesktopAppTaskTracker(ILogger<DesktopAppTaskTracker>? logger = null)
        : this(BuildDefaultSpecs(), enableDynamicPackageDiscovery: true, logger)
    {
    }

    internal DesktopAppTaskTracker(
        IReadOnlyList<WatchedRootSpec> customSpecs,
        bool enableDynamicPackageDiscovery = false,
        ILogger<DesktopAppTaskTracker>? logger = null)
    {
        _staticSpecs = customSpecs ?? throw new ArgumentNullException(nameof(customSpecs));
        _enableDynamicPackageDiscovery = enableDynamicPackageDiscovery;
        _logger = logger ?? NullLogger<DesktopAppTaskTracker>.Instance;
        EnsureWatchers();
    }

    public event Action? TaskStateChanged;

    internal static IReadOnlyList<WatchedRootSpec> BuildDefaultSpecs()
    {
        var specs = new List<WatchedRootSpec>();
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (!string.IsNullOrWhiteSpace(appData))
        {
            specs.Add(new WatchedRootSpec(AppKindClaudeDesktop, Path.Combine(appData, "Claude", "claude-code-sessions")));
            specs.Add(new WatchedRootSpec(AppKindAntigravityApp, Path.Combine(appData, "Antigravity", "User", "workspaceStorage")));
            specs.Add(new WatchedRootSpec(AppKindCursorIde, Path.Combine(appData, "Cursor", "User", "workspaceStorage")));
            specs.Add(new WatchedRootSpec(AppKindWindsurfIde, Path.Combine(appData, "Windsurf", "User", "workspaceStorage")));
            specs.Add(new WatchedRootSpec(AppKindVsCodeIde, Path.Combine(appData, "Code", "User", "workspaceStorage")));
        }

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            specs.Add(new WatchedRootSpec(AppKindClaudeDesktop, Path.Combine(localAppData, "Claude", "claude-code-sessions")));
        }

        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            specs.Add(new WatchedRootSpec(AppKindClaudeDesktop, Path.Combine(userProfile, ".claude", "projects")));
            specs.Add(new WatchedRootSpec(AppKindCodexDesktop, Path.Combine(userProfile, ".codex", "sessions")));
            specs.Add(new WatchedRootSpec(AppKindAntigravityApp, Path.Combine(userProfile, ".gemini", "antigravity")));
        }

        return specs;
    }

    internal void EnsureWatchers()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_watcherGate)
        {
            if (_disposed != 0)
            {
                return;
            }

            foreach (var spec in EnumerateActiveSpecs())
            {
                if (_watchers.ContainsKey(spec.BaseDirectory) || !Directory.Exists(spec.BaseDirectory))
                {
                    continue;
                }

                try
                {
                    var watcher = new FileSystemWatcher(spec.BaseDirectory)
                    {
                        IncludeSubdirectories = true,
                        NotifyFilter = NotifyFilters.FileName |
                                       NotifyFilters.LastWrite |
                                       NotifyFilters.CreationTime |
                                       NotifyFilters.DirectoryName,
                        Filter = spec.Filter
                    };

                    watcher.Created += (_, e) => OnWatchedFileEvent(spec.AppKind, e.FullPath);
                    watcher.Changed += (_, e) => OnWatchedFileEvent(spec.AppKind, e.FullPath);
                    watcher.Renamed += (_, e) => OnWatchedFileEvent(spec.AppKind, e.FullPath);
                    watcher.EnableRaisingEvents = true;

                    _watchers[spec.BaseDirectory] = watcher;
                    _dirtySinceUtc[spec.AppKind] = DateTimeOffset.UtcNow;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Unable to attach FileSystemWatcher to {Directory}.", spec.BaseDirectory);
                }
            }
        }
    }

    internal DesktopTaskAttribution? ResolveActiveTaskForDesktopApp(
        string appKind,
        string hostAppName,
        DateTimeOffset processStartUtc,
        IReadOnlyList<AgentDiscoveryService.ProcessSample> childTaskProcesses,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        DateTimeOffset nowUtc,
        IReadOnlyList<int>? processTreePids = null,
        bool allowLiveHandleInspection = false)
    {
        EnsureWatchers();

        // 1. Inspect live child task subprocesses first (claude.exe, codex.exe, node.exe, pwsh.exe spawned under the desktop app).
        DesktopTaskAttribution? childMatch = ResolveFromChildSubprocesses(
            appKind,
            hostAppName,
            childTaskProcesses,
            registeredWorkspaces,
            nowUtc);

        // 2. Inspect fresh desktop app session/task files (updated by live app or recent FileSystemWatcher signal).
        var sessionMatch = RefreshLatestSessionForKind(appKind, processStartUtc, registeredWorkspaces, nowUtc);

        // 3. Universal fallback: inspect open disk directory handles owned by the desktop app process tree
        //    (< 25ms budgeted, FILE_TYPE_DISK-only so pipes never block).
        DesktopTaskAttribution? handleMatch = null;
        if (allowLiveHandleInspection &&
            OperatingSystem.IsWindows() &&
            processTreePids is { Count: > 0 } &&
            string.IsNullOrWhiteSpace(childMatch?.ProjectPath) &&
            string.IsNullOrWhiteSpace(sessionMatch?.ProjectPath))
        {
            handleMatch = ResolveFromOpenDirectoryHandles(
                appKind,
                hostAppName,
                processTreePids,
                registeredWorkspaces,
                nowUtc);
        }

        if (childMatch is not null && sessionMatch is not null)
        {
            // If the user switched folders inside the desktop UI (session file written strictly after child spawned),
            // let the newer session project path override stale long-lived helper CWDs; otherwise keep richer metadata.
            bool sessionIsNewerThanChild = sessionMatch.FileWriteUtc > childMatch.ObservedUtc.AddMilliseconds(250);
            var effectivePath = sessionIsNewerThanChild || string.IsNullOrWhiteSpace(childMatch.ProjectPath)
                ? sessionMatch.ProjectPath
                : childMatch.ProjectPath;
            var effectiveSource = sessionIsNewerThanChild || string.IsNullOrWhiteSpace(childMatch.ProjectPath)
                ? "Desktop Session"
                : childMatch.AttributionSource;
            var effectiveInner = !string.IsNullOrWhiteSpace(sessionMatch.InnerTaskAgent)
                ? sessionMatch.InnerTaskAgent
                : childMatch.InnerTaskAgent;

            return new DesktopTaskAttribution(
                HostAppName: hostAppName,
                InnerTaskAgent: effectiveInner,
                ProjectPath: effectivePath,
                ActiveTaskName: sessionMatch.ActiveTaskName ?? childMatch.ActiveTaskName,
                AttributionSource: effectiveSource,
                ObservedUtc: sessionMatch.FileWriteUtc > childMatch.ObservedUtc ? sessionMatch.FileWriteUtc : childMatch.ObservedUtc);
        }

        if (childMatch is not null)
        {
            return string.IsNullOrWhiteSpace(childMatch.ProjectPath) && handleMatch is not null
                ? childMatch with
                {
                    ProjectPath = handleMatch.ProjectPath,
                    AttributionSource = handleMatch.AttributionSource
                }
                : childMatch;
        }

        if (sessionMatch is not null)
        {
            return new DesktopTaskAttribution(
                HostAppName: hostAppName,
                InnerTaskAgent: sessionMatch.InnerTaskAgent,
                ProjectPath: sessionMatch.ProjectPath,
                ActiveTaskName: sessionMatch.ActiveTaskName,
                AttributionSource: "Desktop Session",
                ObservedUtc: sessionMatch.FileWriteUtc);
        }

        return handleMatch;
    }

    private static DesktopTaskAttribution? ResolveFromOpenDirectoryHandles(
        string appKind,
        string hostAppName,
        IReadOnlyList<int> processTreePids,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        DateTimeOffset nowUtc)
    {
        var openDirs = OpenDirectoryHandleReader.GetOpenDirectoriesForProcessTreeSafe(processTreePids, budgetMs: 25);
        string? bestCandidate = null;

        foreach (var dir in openDirs)
        {
            if (ProjectAttributionEngine.IsPoisonedOrNonProjectPath(dir, registeredWorkspaces))
            {
                continue;
            }

            var climbed = ProjectAttributionEngine.ClimbToProjectRoot(dir, registeredWorkspaces);
            if (string.IsNullOrWhiteSpace(climbed) ||
                ProjectAttributionEngine.IsPoisonedOrNonProjectPath(climbed, registeredWorkspaces))
            {
                continue;
            }

            if (ProjectAttributionEngine.MatchWorkspace(climbed, registeredWorkspaces) is not null)
            {
                bestCandidate = climbed;
                break;
            }

            if (bestCandidate is null && ProjectAttributionEngine.HasAnyProjectRootMarker(climbed))
            {
                bestCandidate = climbed;
            }
        }

        if (string.IsNullOrWhiteSpace(bestCandidate))
        {
            return null;
        }

        string defaultInner = appKind switch
        {
            AppKindClaudeDesktop => "Claude Code",
            AppKindCodexDesktop => "Codex",
            AppKindAntigravityApp => "Antigravity Agent",
            _ => hostAppName
        };

        return new DesktopTaskAttribution(
            HostAppName: hostAppName,
            InnerTaskAgent: defaultInner,
            ProjectPath: bestCandidate,
            ActiveTaskName: null,
            AttributionSource: "Open Handle",
            ObservedUtc: nowUtc);
    }

    private static DesktopTaskAttribution? ResolveFromChildSubprocesses(
        string appKind,
        string hostAppName,
        IReadOnlyList<AgentDiscoveryService.ProcessSample> childTaskProcesses,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        DateTimeOffset nowUtc)
    {
        if (childTaskProcesses.Count == 0)
        {
            return null;
        }

        string defaultInner = appKind switch
        {
            AppKindClaudeDesktop => "Claude Code",
            AppKindCodexDesktop => "Codex",
            AppKindAntigravityApp => "Antigravity Agent",
            _ => hostAppName
        };

        string? resolvedPath = null;
        string? innerAgent = null;
        DateTimeOffset latestStart = DateTimeOffset.MinValue;

        foreach (var child in childTaskProcesses.OrderByDescending(c => c.StartTimeUtc ?? DateTimeOffset.MinValue))
        {
            var clean = KernelProcessGraphService.NormalizeProcessName(child.ProcessName);
            var cmd = child.CommandLine ?? string.Empty;

            if (innerAgent is null)
            {
                if (appKind == AppKindClaudeDesktop)
                {
                    if (cmd.Contains("cowork", StringComparison.OrdinalIgnoreCase))
                    {
                        innerAgent = "Claude Cowork";
                    }
                    else if (string.Equals(clean, "claude", StringComparison.OrdinalIgnoreCase) ||
                             cmd.Contains("@anthropic-ai/claude-code", StringComparison.OrdinalIgnoreCase) ||
                             cmd.Contains("claude", StringComparison.OrdinalIgnoreCase))
                    {
                        innerAgent = "Claude Code";
                    }
                }
                else if (appKind == AppKindCodexDesktop &&
                         (string.Equals(clean, "codex", StringComparison.OrdinalIgnoreCase) ||
                          cmd.Contains("codex", StringComparison.OrdinalIgnoreCase)))
                {
                    innerAgent = "Codex";
                }
                else if (appKind == AppKindAntigravityApp &&
                         (string.Equals(clean, "agy", StringComparison.OrdinalIgnoreCase) ||
                          cmd.Contains("antigravity", StringComparison.OrdinalIgnoreCase) ||
                          cmd.Contains("language_server", StringComparison.OrdinalIgnoreCase)))
                {
                    innerAgent = "Antigravity Agent";
                }
            }

            if (resolvedPath is null)
            {
                var cliFolder = ProjectAttributionEngine.ExtractFolderFromCommandLine(
                    child.CommandLine,
                    child.PebWorkingDirectory,
                    registeredWorkspaces,
                    allowPositionalFolder: true);

                var candidate = !string.IsNullOrWhiteSpace(cliFolder)
                    ? cliFolder
                    : child.PebWorkingDirectory;

                if (!string.IsNullOrWhiteSpace(candidate))
                {
                    var canonical = ProjectAttributionEngine.CanonicalizeDirectory(candidate);
                    if (!ProjectAttributionEngine.IsNonProjectPath(canonical, registeredWorkspaces))
                    {
                        resolvedPath = canonical;
                        latestStart = child.StartTimeUtc ?? nowUtc;
                    }
                }
            }
        }

        if (innerAgent is null && resolvedPath is null)
        {
            return null;
        }

        return new DesktopTaskAttribution(
            HostAppName: hostAppName,
            InnerTaskAgent: innerAgent ?? defaultInner,
            ProjectPath: resolvedPath,
            ActiveTaskName: null,
            AttributionSource: resolvedPath is not null ? "Child Task CWD" : "Desktop Task",
            ObservedUtc: latestStart != DateTimeOffset.MinValue ? latestStart : nowUtc);
    }

    private CachedSessionMatch? RefreshLatestSessionForKind(
        string appKind,
        DateTimeOffset processStartUtc,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        DateTimeOffset nowUtc)
    {
        bool dirty = _dirtySinceUtc.TryRemove(appKind, out _);
        if (!dirty && _latestByKind.TryGetValue(appKind, out var cached) && cached is not null)
        {
            if (IsSessionFreshEnough(cached.FileWriteUtc, processStartUtc, nowUtc))
            {
                return cached;
            }
        }

        DateTimeOffset minCutoff = processStartUtc != DateTimeOffset.MinValue
            ? processStartUtc.AddSeconds(-2)
            : nowUtc.Subtract(SyntheticTestFreshnessWindow);

        CachedSessionMatch? best = null;
        foreach (var spec in EnumerateActiveSpecs().Where(s => string.Equals(s.AppKind, appKind, StringComparison.OrdinalIgnoreCase)))
        {
            if (!Directory.Exists(spec.BaseDirectory))
            {
                continue;
            }

            try
            {
                var files = EnumerateRecentCandidateFiles(appKind, spec.BaseDirectory, minCutoff);
                foreach (var (filePath, writeUtc) in files)
                {
                    var parsed = ParseSessionMetadataFile(appKind, filePath, writeUtc, registeredWorkspaces);
                    if (parsed is null)
                    {
                        continue;
                    }

                    if (best is null || parsed.FileWriteUtc > best.FileWriteUtc)
                    {
                        best = parsed;
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Non-fatal error scanning desktop task state directory {Directory}.", spec.BaseDirectory);
            }
        }

        _latestByKind[appKind] = best;
        return best;
    }

    private static bool IsSessionFreshEnough(
        DateTimeOffset fileWriteUtc,
        DateTimeOffset processStartUtc,
        DateTimeOffset nowUtc)
    {
        if (processStartUtc != DateTimeOffset.MinValue)
        {
            return fileWriteUtc >= processStartUtc.AddSeconds(-2);
        }

        return fileWriteUtc >= nowUtc.Subtract(SyntheticTestFreshnessWindow);
    }

    private static List<(string Path, DateTimeOffset WriteUtc)> EnumerateRecentCandidateFiles(
        string appKind,
        string rootDir,
        DateTimeOffset minCutoff)
    {
        var results = new List<(string, DateTimeOffset)>();

        try
        {
            var stack = new Stack<(string Dir, int Depth)>();
            stack.Push((rootDir, 0));

            while (stack.Count > 0)
            {
                var (dir, depth) = stack.Pop();
                if (depth > 4)
                {
                    continue;
                }

                IEnumerable<string> files;
                try
                {
                    files = Directory.EnumerateFiles(dir);
                }
                catch
                {
                    continue;
                }

                foreach (var file in files)
                {
                    if (!IsSupportedSessionExtension(appKind, file))
                    {
                        continue;
                    }

                    DateTime writeUtcRaw;
                    try
                    {
                        writeUtcRaw = File.GetLastWriteTimeUtc(file);
                    }
                    catch
                    {
                        continue;
                    }

                    var writeUtc = new DateTimeOffset(writeUtcRaw, TimeSpan.Zero);
                    if (writeUtc >= minCutoff)
                    {
                        results.Add((file, writeUtc));
                    }
                }

                IEnumerable<string> subDirs;
                try
                {
                    subDirs = Directory.EnumerateDirectories(dir);
                }
                catch
                {
                    continue;
                }

                foreach (var sub in subDirs)
                {
                    stack.Push((sub, depth + 1));
                }
            }
        }
        catch
        {
        }

        return results
            .OrderByDescending(x => x.Item2)
            .Take(8)
            .ToList();
    }

    private static bool IsSupportedSessionExtension(string appKind, string filePath)
    {
        var fileName = Path.GetFileName(filePath);
        if (appKind is AppKindAntigravityApp or AppKindCursorIde or AppKindWindsurfIde or AppKindVsCodeIde &&
            fileName.Equals("workspace.json", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (appKind is AppKindCursorIde or AppKindWindsurfIde or AppKindVsCodeIde)
        {
            return false;
        }

        var ext = Path.GetExtension(fileName);
        return ext.Equals(".json", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".jsonl", StringComparison.OrdinalIgnoreCase);
    }

    private static CachedSessionMatch? ParseSessionMetadataFile(
        string appKind,
        string filePath,
        DateTimeOffset writeUtc,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces)
    {
        string content = ReadHeadOrTailSafe(filePath);
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        string? selectedProject = null;
        string? taskTitle = null;
        bool isCowork = filePath.Contains("cowork", StringComparison.OrdinalIgnoreCase) ||
                        content.Contains("\"cowork\"", StringComparison.OrdinalIgnoreCase);

        if (Path.GetExtension(filePath).Equals(".jsonl", StringComparison.OrdinalIgnoreCase))
        {
            var lines = content.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            for (int i = lines.Length - 1; i >= 0; i--)
            {
                if (!lines[i].StartsWith('{'))
                {
                    continue;
                }

                ExtractFromJsonSnippet(lines[i], registeredWorkspaces, ref selectedProject, ref taskTitle);
                if (!string.IsNullOrWhiteSpace(selectedProject))
                {
                    break;
                }
            }
        }
        else
        {
            ExtractFromJsonSnippet(content, registeredWorkspaces, ref selectedProject, ref taskTitle);
        }

        if (string.IsNullOrWhiteSpace(selectedProject))
        {
            return null;
        }

        string innerAgent = appKind switch
        {
            AppKindClaudeDesktop => isCowork ? "Claude Cowork" : "Claude Code",
            AppKindCodexDesktop => "Codex",
            AppKindAntigravityApp => "Antigravity Agent",
            AppKindCursorIde => "Cursor Agent",
            AppKindWindsurfIde => "Windsurf Agent",
            AppKindVsCodeIde => "VS Code Agent",
            _ => "Agent"
        };

        return new CachedSessionMatch(
            InnerTaskAgent: innerAgent,
            ProjectPath: selectedProject,
            ActiveTaskName: taskTitle,
            FileWriteUtc: writeUtc);
    }

    private static string ReadHeadOrTailSafe(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length == 0)
            {
                return string.Empty;
            }

            if (fs.Length <= MaxReadBytes)
            {
                using var reader = new StreamReader(fs);
                return reader.ReadToEnd();
            }

            // For large .jsonl transcripts, inspect header + recent tail where session_meta / current cwd reside.
            fs.Seek(Math.Max(0, fs.Length - MaxReadBytes), SeekOrigin.Begin);
            using var tailReader = new StreamReader(fs);
            return tailReader.ReadToEnd();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static void ExtractFromJsonSnippet(
        string jsonText,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        ref string? selectedProject,
        ref string? taskTitle)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            InspectJsonElement(doc.RootElement, registeredWorkspaces, ref selectedProject, ref taskTitle, depth: 0);
        }
        catch
        {
        }
    }

    private static void InspectJsonElement(
        JsonElement element,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        ref string? selectedProject,
        ref string? taskTitle,
        int depth)
    {
        if (depth > 5)
        {
            return;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            if (string.IsNullOrWhiteSpace(selectedProject))
            {
                foreach (var key in WorkspaceJsonKeys)
                {
                    if (TryGetPropertyCaseInsensitive(element, key, out var prop) && prop.ValueKind == JsonValueKind.String)
                    {
                        var normalized = TryNormalizeValidatedFolder(prop.GetString(), registeredWorkspaces);
                        if (!string.IsNullOrWhiteSpace(normalized))
                        {
                            selectedProject = normalized;
                            break;
                        }
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(selectedProject))
            {
                foreach (var arrayKey in WorkspaceArrayJsonKeys)
                {
                    if (TryGetPropertyCaseInsensitive(element, arrayKey, out var arr) && arr.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in arr.EnumerateArray())
                        {
                            if (item.ValueKind == JsonValueKind.String)
                            {
                                var normalized = TryNormalizeValidatedFolder(item.GetString(), registeredWorkspaces);
                                if (!string.IsNullOrWhiteSpace(normalized))
                                {
                                    selectedProject = normalized;
                                    break;
                                }
                            }
                        }
                    }
                    if (!string.IsNullOrWhiteSpace(selectedProject))
                    {
                        break;
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(taskTitle))
            {
                foreach (var key in TaskTitleJsonKeys)
                {
                    if (TryGetPropertyCaseInsensitive(element, key, out var prop) && prop.ValueKind == JsonValueKind.String)
                    {
                        var val = prop.GetString()?.Trim();
                        if (!string.IsNullOrWhiteSpace(val) && val.Length <= 80)
                        {
                            taskTitle = val;
                            break;
                        }
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(selectedProject))
            {
                foreach (var childProp in element.EnumerateObject())
                {
                    if (childProp.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                    {
                        InspectJsonElement(childProp.Value, registeredWorkspaces, ref selectedProject, ref taskTitle, depth + 1);
                        if (!string.IsNullOrWhiteSpace(selectedProject))
                        {
                            break;
                        }
                    }
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array && string.IsNullOrWhiteSpace(selectedProject))
        {
            foreach (var item in element.EnumerateArray())
            {
                InspectJsonElement(item, registeredWorkspaces, ref selectedProject, ref taskTitle, depth + 1);
                if (!string.IsNullOrWhiteSpace(selectedProject))
                {
                    break;
                }
            }
        }
    }

    private static bool TryGetPropertyCaseInsensitive(JsonElement obj, string targetName, out JsonElement value)
    {
        if (obj.TryGetProperty(targetName, out value))
        {
            return true;
        }

        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, targetName, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    internal static string? TryNormalizeValidatedFolder(
        string? rawValue,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return null;
        }

        var trimmed = rawValue.Trim().Trim('"');
        if (trimmed.StartsWith("file:///", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = Uri.UnescapeDataString(trimmed["file:///".Length..]).Replace('/', '\\');
            if (Regex.IsMatch(trimmed, @"^\\[A-Za-z]:"))
            {
                trimmed = trimmed[1..];
            }
        }

        if (!Path.IsPathRooted(trimmed))
        {
            return null;
        }

        var canonical = ProjectAttributionEngine.CanonicalizeDirectory(trimmed);
        return ProjectAttributionEngine.IsNonProjectPath(canonical, registeredWorkspaces)
            ? null
            : canonical;
    }

    private IEnumerable<WatchedRootSpec> EnumerateActiveSpecs()
    {
        foreach (var spec in _staticSpecs)
        {
            yield return spec;
        }

        if (!_enableDynamicPackageDiscovery)
        {
            yield break;
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            yield break;
        }

        var packagesDir = Path.Combine(localAppData, "Packages");
        if (!Directory.Exists(packagesDir))
        {
            yield break;
        }

        foreach (var dir in SafeGetDirectories(packagesDir, "Claude_*"))
        {
            yield return new WatchedRootSpec(
                AppKindClaudeDesktop,
                Path.Combine(dir, "LocalCache", "Roaming", "Claude", "local-agent-mode-sessions"));
        }

        foreach (var dir in SafeGetDirectories(packagesDir, "OpenAI.ChatGPT-Desktop_*"))
        {
            yield return new WatchedRootSpec(
                AppKindCodexDesktop,
                Path.Combine(dir, "LocalCache"));
        }
    }

    private static string[] SafeGetDirectories(string root, string pattern)
    {
        try
        {
            return Directory.GetDirectories(root, pattern);
        }
        catch
        {
            return [];
        }
    }

    private void OnWatchedFileEvent(string appKind, string? fullPath)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _ = fullPath;
        _dirtySinceUtc[appKind] = DateTimeOffset.UtcNow;

        if (!_hasPendingNotification)
        {
            _hasPendingNotification = true;
            try
            {
                _debounceTimer ??= new Timer(_ => FlushNotification(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                _debounceTimer.Change(WatcherDebounce, Timeout.InfiniteTimeSpan);
            }
            catch
            {
            }
        }
    }

    private void FlushNotification()
    {
        _hasPendingNotification = false;
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            TaskStateChanged?.Invoke();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Error raising DesktopAppTaskTracker change notification.");
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _debounceTimer?.Dispose(); } catch { }
        _debounceTimer = null;

        lock (_watcherGate)
        {
            foreach (var watcher in _watchers.Values)
            {
                try
                {
                    watcher.EnableRaisingEvents = false;
                    watcher.Dispose();
                }
                catch
                {
                }
            }
            _watchers.Clear();
        }
    }
}
