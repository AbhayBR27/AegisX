using AegisX.Daemon.Contracts;
using AegisX.Daemon.Native;
using AegisX.Models;
using AegisX.Services;

namespace AegisX.Daemon.Services;

internal sealed record ProjectAttributionResult(
    string? ProjectPath,
    string? AttributionSource,
    ProjectWorkspace? MatchedWorkspace);

/// <summary>
/// Resolves the canonical project root folder for each detected AI agent session using a strict priority chain:
/// (1) Active AegisX.McpProxy workspace root,
/// (2) Explicit workspace CLI flags (--workspace, --workspace-folder, --folder-uri, --project, --project-dir, --cwd, --repo, -C)
///     or explicit positional CLI entrypoint folder (ignoring --user-data-dir, --extensions-dir, --logs-dir, --config, --settings, etc. and child MCP args),
/// (3) Live PEB CurrentDirectory.DosPath of the originating terminal shell (when cd'd) or agent process,
/// (4) Originating terminal shell PEB CurrentDirectory.DosPath (pwsh/powershell/cmd/bash, never WindowsTerminal/Explorer) ahead of child MCPs,
/// (5) Descendant child PEB CurrentDirectory.DosPath (if non-project exclusions pass),
/// (6) PEB Environment variables (AEGISX_WORKSPACE, PROJECT_ROOT, WORKSPACE_FOLDER, INIT_CWD, PWD), plus open directory handle fallback.
/// </summary>
public sealed class ProjectAttributionEngine
{
    private static readonly string[] ProjectRootMarkers =
    [
        ".git",
        ".gemini",
        ".claude",
        ".cursor",
        ".mcp.json",
        "package.json",
        "pyproject.toml",
        "Cargo.toml",
        "go.mod",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md"
    ];

    private static readonly string[] SafeEnvDirKeys =
    [
        "AEGISX_WORKSPACE",
        "PROJECT_ROOT",
        "WORKSPACE_FOLDER",
        "WORKSPACE_ROOT",
        "INIT_CWD",
        "PWD"
    ];

    private static readonly HashSet<string> ExplicitWorkspaceFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--workspace",
        "--workspace-folder",
        "--folder-uri",
        "--project",
        "--project-dir",
        "--cwd",
        "--repo",
        "-C"
    };

    private static readonly HashSet<string> NonWorkspaceValueFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--user-data-dir",
        "--extensions-dir",
        "--logs-dir",
        "--log-dir",
        "--config",
        "--settings",
        "--mcp-config",
        "--cache-dir",
        "--home",
        "--profile",
        "--locale",
        "--crash-reporter-id",
        "--target",
        "--pipe",
        "--agent",
        "--model",
        "--env",
        "--add-dir",
        "-m"
    };

    private static readonly string[] NonWorkspaceFlagSuffixes =
    [
        "-dir",
        "-path",
        "-file",
        "-config",
        "-settings",
        "-home",
        "-cache",
        "-logs",
        "-log"
    ];

    private static readonly HashSet<string> PoisonedDotDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".gemini",
        ".claude",
        ".codex",
        ".cursor",
        ".vscode",
        ".vscode-server",
        ".antigravity",
        ".windsurf",
        ".trae",
        ".kiro",
        ".opencode",
        ".copilot",
        ".config",
        ".local",
        ".cache",
        ".npm",
        ".pnpm",
        ".yarn",
        ".bun",
        ".uv",
        ".venv",
        ".pyenv",
        ".cargo",
        ".rustup"
    };

    private static readonly string NormalizedUserProfile = NormalizeComparisonPath(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    private static readonly string NormalizedLocalPrograms = NormalizeComparisonPath(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"));

    private static readonly string NormalizedTempDir = NormalizeComparisonPath(Path.GetTempPath());

    private static readonly string[] UserLibraryContainerNames =
    [
        "Downloads",
        "Desktop",
        "Documents"
    ];

    internal ProjectAttributionResult Resolve(
        int pid,
        string? commandLine,
        string? pebWorkingDirectory,
        IReadOnlyDictionary<string, string>? projectEnvVars,
        ProcessLineageInfo? lineage,
        ActiveProxyRecord? matchingProxy,
        IReadOnlyList<string> childCommandLines,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        bool allowLiveHandleInspection = true,
        IReadOnlyList<string?>? childWorkingDirectories = null)
    {
        _ = childCommandLines; // Never resolve workspace folder from arbitrary child MCP server arguments (blender-mcp, brave-search, etc.).

        // Tier 1: Active AegisX.McpProxy workspace root.
        if (matchingProxy is not null)
        {
            var proxyWs = registeredWorkspaces.FirstOrDefault(
                w => string.Equals(w.Id, matchingProxy.WorkspaceId, StringComparison.OrdinalIgnoreCase));
            if (proxyWs is not null && !string.IsNullOrWhiteSpace(proxyWs.Path))
            {
                var canonical = CanonicalizeDirectory(proxyWs.Path);
                if (!IsPoisonedOrNonProjectPath(canonical, registeredWorkspaces))
                {
                    return new ProjectAttributionResult(canonical, "MCP Root", proxyWs);
                }
            }
        }

        var (cliFolder, isExplicitWorkspaceFlag) = ExtractFolderFromCommandLineWithKind(
            commandLine,
            pebWorkingDirectory,
            registeredWorkspaces,
            allowPositionalFolder: true,
            shellWorkingDir: lineage?.ShellWorkingDirectory);

        // Tier 2: Changed Shell CWD (`cd` inside active terminal shell tab) or explicit workspace CLI flag.
        if (lineage?.ShellCwdChanged == true &&
            TryResolveFromCandidatePath(lineage.ShellWorkingDirectory, "Shell CWD", registeredWorkspaces, out var changedShellResult))
        {
            return changedShellResult!;
        }

        if (isExplicitWorkspaceFlag &&
            TryResolveFromCandidatePath(cliFolder, "CLI Flag", registeredWorkspaces, out var explicitCliResult))
        {
            return explicitCliResult!;
        }

        // Tier 3: Live PEB CurrentDirectory.DosPath of the agent process itself (if non-neutral).
        if (TryResolveFromCandidatePath(pebWorkingDirectory, "Process CWD", registeredWorkspaces, out var selfResult))
        {
            return selfResult!;
        }

        // Tier 4: Originating terminal shell PEB CurrentDirectory (pwsh/powershell/cmd/bash, never WindowsTerminal).
        if (TryResolveFromCandidatePath(lineage?.ShellWorkingDirectory, "Shell CWD", registeredWorkspaces, out var shellResult))
        {
            return shellResult!;
        }

        // Tier 5: Live PEB CurrentDirectory.DosPath of descendant child processes.
        if (childWorkingDirectories is not null)
        {
            foreach (var rawChildCwd in childWorkingDirectories)
            {
                if (TryResolveFromCandidatePath(rawChildCwd, "Child CWD", registeredWorkspaces, out var childResult))
                {
                    return childResult!;
                }
            }
        }

        // Tier 6: Generic positional CLI folder argument (never non-workspace flags or dot-dirs).
        if (!isExplicitWorkspaceFlag &&
            TryResolveFromCandidatePath(cliFolder, "CLI Flag", registeredWorkspaces, out var positionalCliResult))
        {
            return positionalCliResult!;
        }

        // Tier 7: PEB Environment variables (AEGISX_WORKSPACE, PROJECT_ROOT, WORKSPACE_FOLDER, INIT_CWD, PWD).
        var envFolder = ResolveEnvDirectory(projectEnvVars, registeredWorkspaces);
        if (TryResolveFromCandidatePath(envFolder, "Process Env", registeredWorkspaces, out var envResult))
        {
            return envResult!;
        }

        // Final fallback: Open disk directory handles via NtQuerySystemInformation + GetFinalPathNameByHandle.
        if (allowLiveHandleInspection && OperatingSystem.IsWindows() && pid > 4)
        {
            var openDirs = OpenDirectoryHandleReader.GetOpenDirectoriesSafe(pid);
            string? bestCandidate = null;
            ProjectWorkspace? bestWorkspace = null;

            foreach (var dir in openDirs)
            {
                if (!TryResolveFromCandidatePath(dir, "Open Handle", registeredWorkspaces, out var handleResult))
                {
                    continue;
                }

                if (handleResult!.MatchedWorkspace is not null)
                {
                    return handleResult;
                }

                bestCandidate ??= handleResult.ProjectPath;
                bestWorkspace ??= handleResult.MatchedWorkspace;
            }

            if (!string.IsNullOrWhiteSpace(bestCandidate))
            {
                return new ProjectAttributionResult(bestCandidate, "Open Handle", bestWorkspace);
            }
        }

        return new ProjectAttributionResult(null, null, null);
    }

    private static bool TryResolveFromCandidatePath(
        string? rawCandidate,
        string sourceLabel,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces,
        out ProjectAttributionResult? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(rawCandidate))
        {
            return false;
        }

        var canonical = CanonicalizeDirectory(rawCandidate);
        if (IsPoisonedOrNonProjectPath(canonical, registeredWorkspaces))
        {
            return false;
        }

        var climbed = ClimbToProjectRoot(canonical, registeredWorkspaces);
        if (string.IsNullOrWhiteSpace(climbed) ||
            IsPoisonedOrNonProjectPath(climbed, registeredWorkspaces) ||
            IsTransientTempDirectoryWithoutMarkers(climbed, registeredWorkspaces))
        {
            return false;
        }

        var matched = MatchWorkspace(climbed, registeredWorkspaces);
        result = new ProjectAttributionResult(matched?.Path ?? climbed, sourceLabel, matched);
        return true;
    }

    internal static ProjectWorkspace? MatchWorkspace(
        string? candidatePath,
        IReadOnlyList<ProjectWorkspace> workspaces)
    {
        if (string.IsNullOrWhiteSpace(candidatePath) || workspaces.Count == 0)
        {
            return null;
        }

        var normDir = PolicyEngine.NormalizeWindowsPath(candidatePath);
        ProjectWorkspace? bestMatch = null;
        int bestLen = -1;

        foreach (var ws in workspaces)
        {
            if (string.IsNullOrWhiteSpace(ws.Path))
            {
                continue;
            }

            var normWs = PolicyEngine.NormalizeWindowsPath(ws.Path);
            if ((string.Equals(normDir, normWs, StringComparison.Ordinal) ||
                 normDir.StartsWith($"{normWs}\\", StringComparison.Ordinal)) &&
                normWs.Length > bestLen)
            {
                bestMatch = ws;
                bestLen = normWs.Length;
            }
        }

        return bestMatch;
    }

    internal static bool IsUsefulWorkspacePath(string? path) =>
        !IsPoisonedOrNonProjectPath(path, registeredWorkspaces: null);

    internal static bool IsNeutralDirectory(
        string? path,
        IReadOnlyList<ProjectWorkspace>? registeredWorkspaces = null) =>
        IsPoisonedOrNonProjectPath(path, registeredWorkspaces);

    internal static bool IsNonProjectPath(
        string? path,
        IReadOnlyList<ProjectWorkspace>? registeredWorkspaces = null) =>
        IsPoisonedOrNonProjectPath(path, registeredWorkspaces);

    internal static bool IsPoisonedOrNonProjectPath(
        string? path,
        IReadOnlyList<ProjectWorkspace>? registeredWorkspaces = null)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        var norm = NormalizeComparisonPath(path);
        if (string.IsNullOrWhiteSpace(norm) || norm.Length <= 3)
        {
            return true;
        }

        // Poisoned-path firewall: reject ANY hidden dot-config/runtime segment anywhere in the path
        // (.gemini, .claude, .codex, .cursor, .vscode, .antigravity, .config, .local, .cache, etc.).
        var segments = norm.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < segments.Length; i++)
        {
            if (i == 0 && segments[0].EndsWith(':'))
            {
                continue;
            }

            if (PoisonedDotDirectories.Contains(segments[i]))
            {
                return true;
            }
        }

        if (norm.Equals(@"c:\users", StringComparison.Ordinal) ||
            norm.Equals(@"c:\users\public", StringComparison.Ordinal) ||
            norm.Equals(@"c:\windows", StringComparison.Ordinal) ||
            norm.StartsWith(@"c:\windows\", StringComparison.Ordinal) ||
            norm.Contains(@"\program files", StringComparison.Ordinal) ||
            norm.Contains(@"\appdata\local\programs", StringComparison.Ordinal) ||
            norm.Contains(@"\appdata\roaming\", StringComparison.Ordinal) ||
            norm.EndsWith(@"\appdata\roaming", StringComparison.Ordinal) ||
            norm.EndsWith(@"\appdata\local", StringComparison.Ordinal) ||
            norm.EndsWith(@"\appdata", StringComparison.Ordinal))
        {
            return true;
        }

        if (norm.Contains(@"\appdata\", StringComparison.Ordinal))
        {
            bool isTempSubdir = !string.IsNullOrEmpty(NormalizedTempDir) &&
                norm.StartsWith($"{NormalizedTempDir}\\", StringComparison.Ordinal);
            if (!isTempSubdir)
            {
                return true;
            }
        }

        if (!string.IsNullOrEmpty(NormalizedTempDir) &&
            string.Equals(norm, NormalizedTempDir, StringComparison.Ordinal))
        {
            return true;
        }

        if (!string.IsNullOrEmpty(NormalizedLocalPrograms) &&
            (string.Equals(norm, NormalizedLocalPrograms, StringComparison.Ordinal) ||
             norm.StartsWith($"{NormalizedLocalPrograms}\\", StringComparison.Ordinal)))
        {
            return true;
        }

        if (!string.IsNullOrEmpty(NormalizedUserProfile))
        {
            if (string.Equals(norm, NormalizedUserProfile, StringComparison.Ordinal))
            {
                return true;
            }

            if (norm.StartsWith($"{NormalizedUserProfile}\\", StringComparison.Ordinal))
            {
                var rel = norm[(NormalizedUserProfile.Length + 1)..];
                if (rel.StartsWith('.'))
                {
                    return true;
                }

                if (rel.Equals("appdata", StringComparison.Ordinal) ||
                    rel.StartsWith("appdata\\", StringComparison.Ordinal))
                {
                    bool isTempSubdir = !string.IsNullOrEmpty(NormalizedTempDir) &&
                        norm.StartsWith($"{NormalizedTempDir}\\", StringComparison.Ordinal);
                    if (!isTempSubdir)
                    {
                        return true;
                    }
                }
            }
        }

        // Reject bare user library containers (Downloads/Desktop/Documents) unless explicitly registered.
        if (IsUserLibraryContainer(norm) &&
            !(registeredWorkspaces is { Count: > 0 } && MatchWorkspace(norm, registeredWorkspaces) is not null))
        {
            return true;
        }

        // Explicitly registered user project workspaces are allowed once OS/poisoned dot-dir checks pass.
        if (registeredWorkspaces is { Count: > 0 } && MatchWorkspace(norm, registeredWorkspaces) is not null)
        {
            return false;
        }

        return false;
    }

    private static bool IsUserLibraryContainer(string path)
    {
        if (string.IsNullOrEmpty(NormalizedUserProfile))
        {
            return false;
        }

        var norm = NormalizeComparisonPath(path);
        if (string.Equals(norm, NormalizedUserProfile, StringComparison.Ordinal))
        {
            return true;
        }

        foreach (var lib in UserLibraryContainerNames)
        {
            if (string.Equals(norm, $"{NormalizedUserProfile}\\{lib.ToLowerInvariant()}", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTransientTempDirectoryWithoutMarkers(
        string candidatePath,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces)
    {
        var norm = NormalizeComparisonPath(candidatePath);
        if (!norm.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) &&
            (string.IsNullOrEmpty(NormalizedTempDir) || !norm.StartsWith($"{NormalizedTempDir}\\", StringComparison.Ordinal)))
        {
            return false;
        }

        return MatchWorkspace(candidatePath, registeredWorkspaces) is null &&
               !HasAnyProjectRootMarker(candidatePath);
    }

    internal static string CanonicalizeDirectory(string path)
    {
        var trimmed = StripDevicePrefixes((path ?? string.Empty).Trim().Trim('"', '\''));
        if (string.IsNullOrEmpty(trimmed))
        {
            return string.Empty;
        }

        var resolved = HardenedPolicyEvaluator.TryResolveFinalTargetPath(trimmed, trimmed);
        if (!string.IsNullOrWhiteSpace(resolved))
        {
            resolved = StripDevicePrefixes(resolved);
            return resolved.Length > 3 ? resolved.TrimEnd('\\', '/') : resolved;
        }

        try
        {
            var full = StripDevicePrefixes(Path.GetFullPath(trimmed));
            return full.Length > 3 ? full.TrimEnd('\\', '/') : full;
        }
        catch
        {
            return trimmed.Length > 3 ? trimmed.TrimEnd('\\', '/') : trimmed;
        }
    }

    internal static string? ExtractFolderFromCommandLine(
        string? commandLine,
        string? baseWorkingDir,
        IReadOnlyList<ProjectWorkspace> workspaces,
        bool allowPositionalFolder = true) =>
        ExtractFolderFromCommandLineWithKind(commandLine, baseWorkingDir, workspaces, allowPositionalFolder).Folder;

    private static (string? Folder, bool IsExplicitFlag) ExtractFolderFromCommandLineWithKind(
        string? commandLine,
        string? baseWorkingDir,
        IReadOnlyList<ProjectWorkspace> workspaces,
        bool allowPositionalFolder = true,
        string? shellWorkingDir = null)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return (null, false);
        }

        string? effectiveBaseDir = null;
        foreach (var rawBase in new[] { baseWorkingDir, shellWorkingDir })
        {
            if (string.IsNullOrWhiteSpace(rawBase))
            {
                continue;
            }

            var canonBase = CanonicalizeDirectory(rawBase);
            if (!IsPoisonedOrNonProjectPath(canonBase, workspaces))
            {
                effectiveBaseDir = canonBase;
                break;
            }
        }

        var tokens = TokenizeArguments(commandLine).Skip(1).ToList();
        for (int i = 0; i < tokens.Count; i++)
        {
            var rawToken = tokens[i].Trim('"', '\'');
            if (string.IsNullOrWhiteSpace(rawToken))
            {
                continue;
            }

            if (rawToken is "--")
            {
                break;
            }

            string? candidate = null;
            bool isExplicitFlag = false;

            if (ExplicitWorkspaceFlags.Contains(rawToken))
            {
                if (i + 1 < tokens.Count)
                {
                    candidate = tokens[++i].Trim('"', '\'');
                    isExplicitFlag = true;
                }
            }
            else if (TryExtractExplicitEqualsFlag(rawToken, out var flagValue))
            {
                candidate = flagValue;
                isExplicitFlag = true;
            }
            else if (rawToken.StartsWith('-'))
            {
                // Skip non-workspace flags (--user-data-dir, --extensions-dir, --logs-dir, --config, --settings, --mcp-config, --cache-dir, --home, etc.)
                // AND consume their following argument token when provided as `--flag <value>`.
                if (!rawToken.Contains('=', StringComparison.Ordinal) &&
                    ShouldConsumeFlagValue(rawToken) &&
                    i + 1 < tokens.Count &&
                    !tokens[i + 1].StartsWith('-'))
                {
                    i++;
                }

                continue;
            }
            else if (allowPositionalFolder)
            {
                candidate = rawToken;
            }

            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            if (candidate.StartsWith("file://", StringComparison.OrdinalIgnoreCase) &&
                Uri.TryCreate(candidate, UriKind.Absolute, out var fileUri) &&
                fileUri.IsFile)
            {
                candidate = Uri.UnescapeDataString(fileUri.LocalPath);
            }

            if ((isExplicitFlag || allowPositionalFolder) &&
                !string.IsNullOrWhiteSpace(effectiveBaseDir) &&
                (candidate is "." or "./" or ".\\" ||
                 candidate.StartsWith("./", StringComparison.Ordinal) ||
                 candidate.StartsWith(@".\", StringComparison.Ordinal)))
            {
                try
                {
                    var resolvedRelative = CanonicalizeDirectory(Path.GetFullPath(Path.Combine(effectiveBaseDir, candidate)));
                    if (Directory.Exists(resolvedRelative) && !IsPoisonedOrNonProjectPath(resolvedRelative, workspaces))
                    {
                        return (resolvedRelative, isExplicitFlag);
                    }
                }
                catch
                {
                }
            }

            candidate = StripDevicePrefixes(candidate);
            if (candidate.Length < 3 ||
                candidate.IndexOfAny(Path.GetInvalidPathChars()) >= 0 ||
                IsPoisonedOrNonProjectPath(candidate, workspaces))
            {
                continue;
            }

            if (candidate.Length >= 3 && char.IsLetter(candidate[0]) && candidate[1] == ':' && candidate[2] is '\\' or '/')
            {
                try
                {
                    if (Directory.Exists(candidate))
                    {
                        var canonCandidate = CanonicalizeDirectory(candidate);
                        if (!IsPoisonedOrNonProjectPath(canonCandidate, workspaces))
                        {
                            return (canonCandidate, isExplicitFlag);
                        }
                    }
                }
                catch
                {
                }
            }
        }

        return (null, false);
    }

    private static bool TryExtractExplicitEqualsFlag(string token, out string value)
    {
        int eqIdx = token.IndexOf('=');
        if (eqIdx > 0)
        {
            var flagName = token[..eqIdx];
            if (ExplicitWorkspaceFlags.Contains(flagName))
            {
                value = token[(eqIdx + 1)..].Trim('"', '\'');
                return true;
            }
        }

        value = string.Empty;
        return false;
    }

    private static bool ShouldConsumeFlagValue(string flagToken)
    {
        if (NonWorkspaceValueFlags.Contains(flagToken))
        {
            return true;
        }

        foreach (var suffix in NonWorkspaceFlagSuffixes)
        {
            if (flagToken.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ResolveEnvDirectory(
        IReadOnlyDictionary<string, string>? projectEnvVars,
        IReadOnlyList<ProjectWorkspace> workspaces)
    {
        if (projectEnvVars is null || projectEnvVars.Count == 0)
        {
            return null;
        }

        foreach (var key in SafeEnvDirKeys)
        {
            if (projectEnvVars.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
            {
                var canon = CanonicalizeDirectory(val);
                if (!IsNonProjectPath(canon, workspaces) && Directory.Exists(canon))
                {
                    return canon;
                }
            }
        }

        if (projectEnvVars.TryGetValue("VIRTUAL_ENV", out var venv) && !string.IsNullOrWhiteSpace(venv))
        {
            var parent = Path.GetDirectoryName(venv.TrimEnd('\\', '/'));
            if (!string.IsNullOrWhiteSpace(parent))
            {
                var canonParent = CanonicalizeDirectory(parent);
                if (!IsNonProjectPath(canonParent, workspaces) && Directory.Exists(canonParent))
                {
                    return canonParent;
                }
            }
        }

        return null;
    }

    internal static string? ClimbToProjectRoot(
        string startDir,
        IReadOnlyList<ProjectWorkspace> registeredWorkspaces)
    {
        var canonicalStart = CanonicalizeDirectory(startDir);
        if (string.IsNullOrWhiteSpace(canonicalStart) ||
            IsPoisonedOrNonProjectPath(canonicalStart, registeredWorkspaces))
        {
            return null;
        }

        var registered = MatchWorkspace(canonicalStart, registeredWorkspaces);
        if (registered is not null)
        {
            var regPath = CanonicalizeDirectory(registered.Path);
            return IsPoisonedOrNonProjectPath(regPath, registeredWorkspaces) ? null : regPath;
        }

        try
        {
            if (!Directory.Exists(canonicalStart))
            {
                return canonicalStart;
            }

            // Climb only up to the nearest repo/project marker; abort immediately on any poisoned directory.
            var current = canonicalStart;
            for (int depth = 0; depth < 6; depth++)
            {
                if (IsPoisonedOrNonProjectPath(current, registeredWorkspaces))
                {
                    return null;
                }

                if (HasAnyProjectRootMarker(current))
                {
                    return CanonicalizeDirectory(current);
                }

                var parent = Directory.GetParent(current)?.FullName;
                if (string.IsNullOrWhiteSpace(parent) ||
                    parent.Length <= 3 ||
                    IsPoisonedOrNonProjectPath(parent, registeredWorkspaces) ||
                    IsUserLibraryContainer(parent))
                {
                    break;
                }

                current = parent;
            }
        }
        catch
        {
        }

        return IsPoisonedOrNonProjectPath(canonicalStart, registeredWorkspaces)
            ? null
            : canonicalStart;
    }

    internal static bool HasAnyProjectRootMarker(string dir)
    {
        foreach (var marker in ProjectRootMarkers)
        {
            var candidate = Path.Combine(dir, marker);
            if (Directory.Exists(candidate) || File.Exists(candidate))
            {
                return true;
            }
        }

        try
        {
            return Directory.EnumerateFiles(dir, "*.sln", SearchOption.TopDirectoryOnly).Any();
        }
        catch
        {
            return false;
        }
    }

    private static string StripDevicePrefixes(string raw)
    {
        if (raw.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + raw[8..];
        }

        if (raw.StartsWith(@"\??\", StringComparison.Ordinal) ||
            raw.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return raw[4..];
        }

        return raw;
    }

    private static string NormalizeComparisonPath(string path) =>
        StripDevicePrefixes((path ?? string.Empty).Trim().Trim('"', '\''))
            .Replace('/', '\\')
            .TrimEnd('\\')
            .ToLowerInvariant();

    private static IEnumerable<string> TokenizeArguments(string commandLine)
    {
        var current = new System.Text.StringBuilder();
        bool inQuotes = false;

        foreach (char ch in commandLine)
        {
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (char.IsWhiteSpace(ch) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    yield return current.ToString();
                    current.Clear();
                }
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0)
        {
            yield return current.ToString();
        }
    }
}
