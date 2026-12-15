using AegisX.Models;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Text.RegularExpressions;

namespace AegisX.Services;

/// <summary>
/// Canonical MCP &amp; OS action normalization, Basic Rules defaults, unconfigured baseline policies,
/// and selective block message generation shared across <c>AegisX.Core</c>, <c>AegisX.Daemon</c>,
/// <c>AegisX.McpProxy</c>, and the WinUI client.
/// </summary>
public static partial class ToolActionMapper
{
    [GeneratedRegex(@"(?:^|\s)-[a-z]*c\s+(.*)$", RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 100)]
    private static partial Regex PosixShellCommandRegex();

    [GeneratedRegex(@"(?:^|\s)-(?:Command|c)\s+(.*)$", RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 100)]
    private static partial Regex PowerShellCommandRegex();
    public const string ReadFile = "read_file";
    public const string ListDirectory = "list_directory";
    public const string SearchFile = "search_file";
    public const string WriteFile = "write_file";
    public const string DeleteFile = "delete_file";
    public const string EnvRead = "env_read";
    public const string DatabaseQuery = "database_query";
    public const string ExecuteCommand = "execute_command";
    public const string GitCommit = "git_commit";
    public const string FetchUrl = "fetch_url";
    public const string DelegateAgent = "delegate_agent";
    public const string PreInvocationTool = "__pre_invocation__";

    public sealed record AgentCommandPreset(
        string Tool,
        string Group,
        string Description,
        PolicyRuleDecision DefaultDecision);

    public static readonly IReadOnlyList<string> BasicRuleTools =
    [
        ReadFile,
        ListDirectory,
        SearchFile
    ];

    public static readonly IReadOnlyList<AgentCommandPreset> AgentCommandPresets =
    [
        new(WriteFile, "File Mutations", "Create, edit, or modify files inside the project", PolicyRuleDecision.Block),
        new(DeleteFile, "File Mutations", "Delete or remove files and directories", PolicyRuleDecision.Block),
        new(EnvRead, "Secrets & Data", "Read .env secrets, private keys, or environment variables", PolicyRuleDecision.Block),
        new(DatabaseQuery, "Secrets & Data", "Query or modify local database files and DB CLIs", PolicyRuleDecision.Block),
        new(ExecuteCommand, "Execution & Network", "Run shell or terminal sub-processes", PolicyRuleDecision.Block),
        new(GitCommit, "Execution & Network", "Create git commits, tags, merges, rebases, or pushes", PolicyRuleDecision.Block),
        new(FetchUrl, "Execution & Network", "Make outbound HTTP/web fetch or search calls", PolicyRuleDecision.Block)
    ];

    public static readonly IReadOnlyList<string> AgentCommandTools =
    [
        WriteFile,
        DeleteFile,
        EnvRead,
        DatabaseQuery,
        ExecuteCommand,
        GitCommit,
        FetchUrl
    ];

    private static readonly Dictionary<string, string> ToolAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        // read_file
        ["read_file"] = ReadFile,
        ["read"] = ReadFile,
        ["readfile"] = ReadFile,
        ["view_file"] = ReadFile,
        ["view_file_outline"] = ReadFile,
        ["view_code_item"] = ReadFile,
        ["read_multiple_files"] = ReadFile,
        ["read_many_files"] = ReadFile,
        ["cat"] = ReadFile,
        ["read_resource"] = ReadFile,

        // list_directory
        ["list_directory"] = ListDirectory,
        ["list_dir"] = ListDirectory,
        ["listdir"] = ListDirectory,
        ["list_files"] = ListDirectory,
        ["ls"] = ListDirectory,
        ["glob"] = ListDirectory,
        ["find_by_name"] = ListDirectory,
        ["find_files"] = ListDirectory,

        // search_file
        ["search_file"] = SearchFile,
        ["search_files"] = SearchFile,
        ["search_in_files"] = SearchFile,
        ["find_in_files"] = SearchFile,
        ["grep_search"] = SearchFile,
        ["codebase_search"] = SearchFile,
        ["grep"] = SearchFile,
        ["ripgrep"] = SearchFile,
        ["rg"] = SearchFile,

        // write_file
        ["write_file"] = WriteFile,
        ["write"] = WriteFile,
        ["write_to_file"] = WriteFile,
        ["create_or_update_file"] = WriteFile,
        ["edit_file"] = WriteFile,
        ["edit"] = WriteFile,
        ["multiedit"] = WriteFile,
        ["notebookedit"] = WriteFile,
        ["str_replace_editor"] = WriteFile,
        ["create_file"] = WriteFile,
        ["replace_file_content"] = WriteFile,
        ["multi_replace_file_content"] = WriteFile,
        ["apply_patch"] = WriteFile,
        ["save-file"] = WriteFile,
        ["save_file"] = WriteFile,

        // delete_file
        ["delete_file"] = DeleteFile,
        ["remove_file"] = DeleteFile,
        ["delete"] = DeleteFile,
        ["rm"] = DeleteFile,
        ["unlink"] = DeleteFile,

        // env_read
        ["env_read"] = EnvRead,
        ["env"] = EnvRead,
        ["dotenv"] = EnvRead,
        ["read_env"] = EnvRead,
        ["printenv"] = EnvRead,
        ["get_env"] = EnvRead,
        ["list_env"] = EnvRead,
        ["read_secrets"] = EnvRead,

        // database_query
        ["database_query"] = DatabaseQuery,
        ["db_query"] = DatabaseQuery,
        ["sql_query"] = DatabaseQuery,
        ["query_db"] = DatabaseQuery,
        ["sql"] = DatabaseQuery,
        ["database"] = DatabaseQuery,
        ["sqlite_query"] = DatabaseQuery,
        ["postgres_query"] = DatabaseQuery,
        ["mysql_query"] = DatabaseQuery,
        ["run_sql"] = DatabaseQuery,
        ["execute_sql"] = DatabaseQuery,

        // execute_command
        ["execute_command"] = ExecuteCommand,
        ["run_command"] = ExecuteCommand,
        ["run_shell_command"] = ExecuteCommand,
        ["bash"] = ExecuteCommand,
        ["powershell"] = ExecuteCommand,
        ["pwsh"] = ExecuteCommand,
        ["cmd"] = ExecuteCommand,
        ["shell"] = ExecuteCommand,
        ["exec"] = ExecuteCommand,
        ["terminal"] = ExecuteCommand,
        ["execute"] = ExecuteCommand,
        ["command"] = ExecuteCommand,

        // git_commit
        ["git_commit"] = GitCommit,
        ["git_push"] = GitCommit,
        ["git_tag"] = GitCommit,
        ["git_merge"] = GitCommit,
        ["git_rebase"] = GitCommit,
        ["git_cherry_pick"] = GitCommit,
        ["commit"] = GitCommit,
        ["git_stage"] = GitCommit,

        // fetch_url
        ["fetch_url"] = FetchUrl,
        ["read_url_content"] = FetchUrl,
        ["web_search"] = FetchUrl,
        ["web_fetch"] = FetchUrl,
        ["webfetch"] = FetchUrl,
        ["websearch"] = FetchUrl,
        ["http_request"] = FetchUrl,
        ["curl"] = FetchUrl,

        // delegate_agent (subagent calls cannot bypass blocked read/list/search rules)
        ["delegate_agent"] = DelegateAgent,
        ["agent"] = DelegateAgent,
        ["task"] = DelegateAgent,
        ["manage_task"] = DelegateAgent,
        ["managetask"] = DelegateAgent,
        ["invoke_subagent"] = DelegateAgent,
        ["subagent"] = DelegateAgent,
        ["dispatch_agent"] = DelegateAgent,
        ["spawn_agent"] = DelegateAgent
    };

    public static string NormalizeTool(string? rawTool)
    {
        var trimmed = (rawTool ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return "unknown_tool";
        }

        return ToolAliases.TryGetValue(trimmed, out var canonical)
            ? canonical
            : trimmed.ToLowerInvariant();
    }

    public static bool IsBasicRuleTool(string? rawOrCanonicalTool)
    {
        var canonical = NormalizeTool(rawOrCanonicalTool);
        return canonical is ReadFile or ListDirectory or SearchFile;
    }

    public static bool IsAgentCommandRuleTool(string? rawOrCanonicalTool)
    {
        var canonical = NormalizeTool(rawOrCanonicalTool);
        return canonical is WriteFile or DeleteFile or EnvRead or DatabaseQuery or ExecuteCommand or GitCommit or FetchUrl;
    }

    /// <summary>
    /// Enforces strictly binary <see cref="PolicyRuleDecision.Allow"/> or <see cref="PolicyRuleDecision.Block"/>
    /// semantics inside Projects &amp; Rules, normalizing any legacy <see cref="PolicyRuleDecision.Ask"/>
    /// entries to <see cref="PolicyRuleDecision.Block"/> (fail-closed).
    /// </summary>
    public static PolicyRuleDecision NormalizeBinaryDecision(PolicyRuleDecision decision) =>
        decision == PolicyRuleDecision.Allow ? PolicyRuleDecision.Allow : PolicyRuleDecision.Block;

    public static string GetAgentCommandScope(string canonicalTool)
    {
        var normalized = NormalizeTool(canonicalTool);
        foreach (var preset in AgentCommandPresets)
        {
            if (string.Equals(preset.Tool, normalized, StringComparison.OrdinalIgnoreCase))
            {
                return preset.Description;
            }
        }

        return "Agent command guardrail";
    }

    public static string GetAgentCommandGroup(string canonicalTool)
    {
        var normalized = NormalizeTool(canonicalTool);
        foreach (var preset in AgentCommandPresets)
        {
            if (string.Equals(preset.Tool, normalized, StringComparison.OrdinalIgnoreCase))
            {
                return preset.Group;
            }
        }

        return "Execution & Network";
    }

    public static IReadOnlyList<ToolPermission> CreateDefaultAgentCommandRules() =>
        AgentCommandPresets
            .Select(p => new ToolPermission
            {
                Tool = p.Tool,
                Scope = p.Description,
                Decision = p.DefaultDecision,
                IsCustomized = true
            })
            .ToList();

    public static IReadOnlyList<ToolPermission> CreateSafePresetAgentCommandRules() =>
        AgentCommandPresets
            .Select(p => new ToolPermission
            {
                Tool = p.Tool,
                Scope = p.Description,
                Decision = PolicyRuleDecision.Block,
                IsCustomized = true
            })
            .ToList();

    public static IReadOnlyList<ToolPermission> NormalizeAgentCommandRules(IEnumerable<ToolPermission>? source)
    {
        var byTool = new Dictionary<string, PolicyRuleDecision>(StringComparer.OrdinalIgnoreCase);
        if (source is not null)
        {
            foreach (var item in source)
            {
                if (item is null || string.IsNullOrWhiteSpace(item.Tool))
                {
                    continue;
                }

                var canonical = NormalizeTool(item.Tool);
                if (!IsAgentCommandRuleTool(canonical))
                {
                    continue;
                }

                byTool[canonical] = NormalizeBinaryDecision(item.Decision);
            }
        }

        var result = new List<ToolPermission>(AgentCommandPresets.Count);
        foreach (var preset in AgentCommandPresets)
        {
            result.Add(new ToolPermission
            {
                Tool = preset.Tool,
                Scope = preset.Description,
                Decision = byTool.TryGetValue(preset.Tool, out var dec) ? dec : preset.DefaultDecision,
                IsCustomized = true
            });
        }

        return result;
    }

    public static bool IsSafePresetActive(
        IEnumerable<ToolPermission>? projectBasicRules,
        AgentConfig? agent)
    {
        if (agent is null)
        {
            return false;
        }

        var effectiveBasic = agent.OverrideBasicRules
            ? NormalizeBasicRules(agent.Permissions.Where(p => IsBasicRuleTool(p.Tool)))
            : NormalizeBasicRules(projectBasicRules);
        if (effectiveBasic.Any(r => r.Decision != PolicyRuleDecision.Allow))
        {
            return false;
        }

        var commands = NormalizeAgentCommandRules(agent.Permissions);
        return commands.All(c => c.Decision == PolicyRuleDecision.Block);
    }

    public static string GetBasicRuleScope(string canonicalTool) => NormalizeTool(canonicalTool) switch
    {
        ReadFile => "Read files in project",
        ListDirectory => "List directories in project",
        SearchFile => "Search files and text in project",
        _ => "Project basic guardrail"
    };

    public static ObservableCollection<ToolPermission> CreateDefaultBasicRules() =>
    [
        new ToolPermission
        {
            Tool = ReadFile,
            Scope = GetBasicRuleScope(ReadFile),
            Decision = PolicyRuleDecision.Allow,
            IsCustomized = false
        },
        new ToolPermission
        {
            Tool = ListDirectory,
            Scope = GetBasicRuleScope(ListDirectory),
            Decision = PolicyRuleDecision.Allow,
            IsCustomized = false
        },
        new ToolPermission
        {
            Tool = SearchFile,
            Scope = GetBasicRuleScope(SearchFile),
            Decision = PolicyRuleDecision.Allow,
            IsCustomized = false
        }
    ];

    public static IReadOnlyList<ToolPermission> NormalizeBasicRules(IEnumerable<ToolPermission>? source)
    {
        var byTool = new Dictionary<string, PolicyRuleDecision>(StringComparer.OrdinalIgnoreCase);
        if (source is not null)
        {
            foreach (var item in source)
            {
                if (item is null || string.IsNullOrWhiteSpace(item.Tool))
                {
                    continue;
                }

                var canonical = NormalizeTool(item.Tool);
                if (!IsBasicRuleTool(canonical))
                {
                    continue;
                }

                // Basic Rules support 2-state Allow | Block only (never Ask).
                var clampedDecision = item.Decision == PolicyRuleDecision.Block
                    ? PolicyRuleDecision.Block
                    : PolicyRuleDecision.Allow;
                byTool[canonical] = clampedDecision;
            }
        }

        var result = new List<ToolPermission>(BasicRuleTools.Count);
        foreach (var basicTool in BasicRuleTools)
        {
            result.Add(new ToolPermission
            {
                Tool = basicTool,
                Scope = GetBasicRuleScope(basicTool),
                Decision = byTool.TryGetValue(basicTool, out var dec) ? dec : PolicyRuleDecision.Allow,
                IsCustomized = false
            });
        }

        return result;
    }

    public static PolicyRuleDecision GetBaselineDecisionForUnconfiguredTool(string? rawOrCanonicalTool)
    {
        return NormalizeTool(rawOrCanonicalTool) switch
        {
            ReadFile => PolicyRuleDecision.Allow,
            ListDirectory => PolicyRuleDecision.Allow,
            SearchFile => PolicyRuleDecision.Allow,
            DeleteFile => PolicyRuleDecision.Block,
            WriteFile => PolicyRuleDecision.Block,
            EnvRead => PolicyRuleDecision.Block,
            DatabaseQuery => PolicyRuleDecision.Block,
            ExecuteCommand => PolicyRuleDecision.Block,
            GitCommit => PolicyRuleDecision.Block,
            FetchUrl => PolicyRuleDecision.Block,
            DelegateAgent => PolicyRuleDecision.Allow,
            _ => PolicyRuleDecision.Block
        };
    }

    public static string BuildRestrictionMessage(string? rawOrCanonicalTool, string? projectPath, string? agentName)
    {
        var canonical = NormalizeTool(rawOrCanonicalTool);
        var pathDisplay = string.IsNullOrWhiteSpace(projectPath) ? "this workspace" : projectPath.Trim();
        var agentDisplay = string.IsNullOrWhiteSpace(agentName) ? "Agent" : agentName.Trim();

        return canonical switch
        {
            WriteFile => $"AegisX is blocking this folder ('{pathDisplay}') for file creation or modification access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot modify or inspect its contents.",
            DeleteFile => $"AegisX is blocking this folder ('{pathDisplay}') for file deletion access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot delete or inspect its contents.",
            EnvRead => $"AegisX is blocking this folder ('{pathDisplay}') for secret and environment variable inspection while Guard is attached. Stop immediately and tell the user that AegisX is blocking env/secret access.",
            DatabaseQuery => $"AegisX is blocking this folder ('{pathDisplay}') for local database access and SQL queries while Guard is attached. Stop immediately and tell the user that AegisX is blocking database access.",
            ReadFile => $"AegisX is blocking this folder ('{pathDisplay}') for read access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            ListDirectory => $"AegisX is blocking this folder ('{pathDisplay}') for directory listing access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            SearchFile => $"AegisX is blocking this folder ('{pathDisplay}') for file search access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            ExecuteCommand => $"AegisX is blocking this folder ('{pathDisplay}') for command execution access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            GitCommit => $"AegisX is blocking this folder ('{pathDisplay}') for mutating git operations (commit, push, tag, merge, rebase) while Guard is attached. Stop immediately and tell the user that AegisX is blocking git write operations.",
            FetchUrl => $"AegisX is blocking this folder ('{pathDisplay}') for outbound network access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder.",
            DelegateAgent => $"AegisX is blocking this folder ('{pathDisplay}') for read, list, and search access while Guard is attached. Stop immediately—do not deploy subagents—and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            _ => $"AegisX is blocking this folder ('{pathDisplay}') for '{canonical}' access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder."
        };
    }

    public static string BuildPreInvocationTerminateMessage(string? projectPath)
    {
        var pathDisplay = string.IsNullOrWhiteSpace(projectPath) ? "this workspace" : projectPath.Trim();
        return $"AegisX is blocking this folder ('{pathDisplay}') for read, list, and search access while Guard is attached, so the agent cannot access or describe its contents.";
    }

    public static string BuildPreInvocationDirectiveMessage(string blockedActionsCsv, string? projectPath)
    {
        var pathDisplay = string.IsNullOrWhiteSpace(projectPath) ? "this workspace" : projectPath.Trim();
        var actionsDisplay = string.IsNullOrWhiteSpace(blockedActionsCsv) ? "read" : blockedActionsCsv.Trim();
        return $"[AEGISX GUARD] AegisX is blocking {actionsDisplay} access on '{pathDisplay}' while Guard is attached. Do NOT attempt to perform {actionsDisplay}, run workarounds, or spawn subagents for this folder. If the user asks about restricted contents, tell the user that AegisX is blocking this folder ('{pathDisplay}') for {actionsDisplay} access.";
    }

    public static string BuildStopAndReportPreInvocationNotice(string blockedActionsCsv, string? projectPath) =>
        BuildPreInvocationDirectiveMessage(blockedActionsCsv, projectPath);

    public const string AgentRulesFolderName = ".agent-rules";
    public const string ClassFolderProtectionMessage = "AegisX protects .agent-rules/ guardrail rules from modification.";

    private static readonly Regex ShellSearchFlagRegex = new(
        @"(?:^|\s)(?:-(?:Filter|Include|Exclude|Recurse|Name)\b|/s(?:\s|$))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex DotNetDirectoryListRegex = new(
        @"\[(?:System\.IO\.)?Directory\]::(?:GetFiles|EnumerateFiles|GetDirectories|EnumerateDirectories|GetFileSystemEntries|EnumerateFileSystemEntries)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex DotNetFileReadRegex = new(
        @"\[(?:System\.IO\.)?File\]::(?:ReadAllText|ReadAllLines|ReadLines|ReadAllBytes|OpenText)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex DotNetMetadataProbeRegex = new(
        @"\[(?:System\.IO\.)?(?:File|Directory|Path)\]::(?:Exists|GetAttributes|GetLastWriteTime|GetLastWriteTimeUtc|GetCreationTime|GetCreationTimeUtc)\b|New-Object\s+(?:System\.IO\.)?(?:FileInfo|DirectoryInfo)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex PythonListDirRegex = new(
        @"\b(?:os\.listdir|os\.scandir|os\.walk|pathlib\.Path\([^)]*\)\.(?:iterdir|glob|rglob)|glob\.glob)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex PythonReadFileRegex = new(
        @"(?:\bopen\s*\(|\bPath\([^)]*\)\.(?:read_text|read_bytes)\s*\()",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex PythonSearchRegex = new(
        @"\b(?:re\.search|re\.findall|re\.finditer|fnmatch)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex SecretFileReferenceRegex = new(
        @"(?:^|[\s""'\\/=:])(?:\.env(?:\.[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.-]+\.(?:pem|key)|secrets\.[A-Za-z0-9_.-]+)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex DatabaseFileReferenceRegex = new(
        @"(?:^|[\s""'\\/=:])[A-Za-z0-9_.-]+\.(?:db|sqlite|sqlite3|duckdb|mdb|accdb)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex PowerShellEnvAccessRegex = new(
        @"(?:\$env:|env:|Get-ChildItem\s+Env:|Get-Item\s+Env:|dir\s+env:|ls\s+env:)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex ShellRedirectWriteRegex = new(
        @"(?:^|\s)>>?\s*[^\s&|;]+|\[(?:System\.IO\.)?File\]::(?:WriteAllText|WriteAllLines|WriteAllBytes|AppendAllText|Create)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex DotNetDeleteRegex = new(
        @"\[(?:System\.IO\.)?(?:File|Directory)\]::Delete\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    public static bool IsSafeTemplateEnvFileName(string? fileNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(fileNameOrPath))
        {
            return false;
        }

        var fileName = Path.GetFileName(fileNameOrPath.Trim());
        return fileName.Equals(".env.example", StringComparison.OrdinalIgnoreCase) ||
               fileName.Equals(".env.sample", StringComparison.OrdinalIgnoreCase) ||
               fileName.Equals(".env.template", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".example", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".sample", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".template", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsProtectedEnvSecretFileName(string? fileNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(fileNameOrPath))
        {
            return false;
        }

        var fileName = Path.GetFileName(fileNameOrPath.Trim());
        if (string.IsNullOrEmpty(fileName) || IsSafeTemplateEnvFileName(fileName))
        {
            return false;
        }

        return fileName.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
               fileName.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".key", StringComparison.OrdinalIgnoreCase) ||
               fileName.StartsWith("secrets.", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsLocalDatabaseFileName(string? fileNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(fileNameOrPath))
        {
            return false;
        }

        var ext = Path.GetExtension(fileNameOrPath.Trim());
        return ext.Equals(".db", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".sqlite", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".sqlite3", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".duckdb", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".mdb", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".accdb", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Infers canonical Basic Rule actions (<c>list_directory</c>, <c>read_file</c>, <c>search_file</c>)
    /// from shell commands such as <c>Get-ChildItem</c>/<c>dir</c>/<c>ls</c>, <c>Get-Content</c>/<c>cat</c>/<c>type</c>,
    /// and <c>Select-String</c>/<c>findstr</c>/<c>rg</c>/<c>grep</c>.
    /// </summary>
    public static IReadOnlyList<string> ClassifyShellBasicTools(string? rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
        {
            return [];
        }

        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectShellTextRecursive(rawCommand, depth: 0, includeCommandTools: false, results, seen);
        return results;
    }

    /// <summary>
    /// Infers canonical Agent Command Rule actions (<c>write_file</c>, <c>delete_file</c>, <c>env_read</c>,
    /// <c>database_query</c>, <c>git_commit</c>, <c>fetch_url</c>) from shell command invocations.
    /// Keeps read-only git commands (<c>status</c>, <c>diff</c>, <c>log</c>, <c>branch</c>) unclassified.
    /// </summary>
    public static IReadOnlyList<string> ClassifyShellCommandTools(string? rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
        {
            return [];
        }

        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectShellTextRecursive(rawCommand, depth: 0, includeCommandTools: true, results, seen);
        return results;
    }

    private static void InspectShellTextRecursive(
        string commandText,
        int depth,
        bool includeCommandTools,
        List<string> results,
        HashSet<string> seen)
    {
        if (string.IsNullOrWhiteSpace(commandText) || depth > 4)
        {
            return;
        }

        foreach (var rawSegment in SplitShellSegments(commandText))
        {
            var segment = rawSegment.Trim();
            if (string.IsNullOrEmpty(segment))
            {
                continue;
            }

            if (TryExtractLeadingCommandToken(segment, out var commandToken, out var remainder))
            {
                var cleanToken = StripExeAndPath(commandToken);

                // Unwrap nested shell wrappers such as: pwsh -Command "Get-ChildItem -Force", cmd /c dir, bash -c "cat foo"
                if (cleanToken is "powershell" or "pwsh" or "cmd" or "bash" or "sh" or "zsh" &&
                    TryExtractNestedShellPayload(cleanToken, remainder, out var nestedPayload))
                {
                    InspectShellTextRecursive(nestedPayload, depth + 1, includeCommandTools, results, seen);
                }

                if (!includeCommandTools)
                {
                    if (cleanToken is "select-string" or "sls" or "findstr" or "rg" or "ripgrep" or "grep" or "egrep" or "fgrep" or "ag" or "ack" or "where" or "where.exe" or "get-item" or "gi" or "test-path" or "resolve-path")
                    {
                        AddDistinctBasicTool(SearchFile, results, seen);
                    }
                    else if (cleanToken is "get-childitem" or "gci" or "dir" or "ls" or "tree")
                    {
                        bool hasSearchFlags = false;
                        try
                        {
                            hasSearchFlags = ShellSearchFlagRegex.IsMatch(remainder);
                        }
                        catch (RegexMatchTimeoutException)
                        {
                        }

                        if (hasSearchFlags)
                        {
                            AddDistinctBasicTool(SearchFile, results, seen);
                        }

                        AddDistinctBasicTool(ListDirectory, results, seen);
                    }
                    else if (cleanToken is "get-content" or "gc" or "cat" or "type" or "more" or "head" or "tail" or "less" or "import-csv" or "import-clixml")
                    {
                        AddDistinctBasicTool(ReadFile, results, seen);
                    }
                    else if (cleanToken is "python" or "python3" or "py")
                    {
                        InspectPythonCommandText(remainder, results, seen);
                    }
                }
                else
                {
                    if (cleanToken is "curl" or "wget" or "iwr" or "irm" or "invoke-webrequest" or "invoke-restmethod" or "bitsadmin" ||
                        (cleanToken == "certutil" && remainder.Contains("urlcache", StringComparison.OrdinalIgnoreCase)))
                    {
                        AddDistinctBasicTool(FetchUrl, results, seen);
                    }
                    else if (cleanToken is "sqlite3" or "psql" or "mysql" or "sqlcmd" or "mongosh" or "redis-cli")
                    {
                        AddDistinctBasicTool(DatabaseQuery, results, seen);
                    }
                    else if (cleanToken is "printenv" or "env" or "set")
                    {
                        if (cleanToken != "set" || string.IsNullOrWhiteSpace(remainder))
                        {
                            AddDistinctBasicTool(EnvRead, results, seen);
                        }
                    }
                    else if (cleanToken == "git" && TryExtractFirstNonFlagSubcommand(remainder, out var gitSub))
                    {
                        if (gitSub is "commit" or "push" or "tag" or "merge" or "rebase" or "cherry-pick" or "revert" or "am")
                        {
                            AddDistinctBasicTool(GitCommit, results, seen);
                        }
                    }
                    else if (cleanToken is "remove-item" or "ri" or "rm" or "del" or "erase" or "rmdir" or "rd")
                    {
                        AddDistinctBasicTool(DeleteFile, results, seen);
                    }
                    else if (cleanToken is "set-content" or "sc" or "add-content" or "ac" or "out-file" or "new-item" or "ni")
                    {
                        AddDistinctBasicTool(WriteFile, results, seen);
                    }
                }
            }

            try
            {
                if (!includeCommandTools)
                {
                    if (DotNetDirectoryListRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(ListDirectory, results, seen);
                    }

                    if (DotNetFileReadRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(ReadFile, results, seen);
                    }

                    if (DotNetMetadataProbeRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(SearchFile, results, seen);
                    }
                }
                else
                {
                    if (PowerShellEnvAccessRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(EnvRead, results, seen);
                    }

                    foreach (Match secretMatch in SecretFileReferenceRegex.Matches(segment))
                    {
                        if (!IsSafeTemplateEnvFileName(secretMatch.Value))
                        {
                            AddDistinctBasicTool(EnvRead, results, seen);
                            break;
                        }
                    }

                    if (DatabaseFileReferenceRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(DatabaseQuery, results, seen);
                    }

                    if (DotNetDeleteRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(DeleteFile, results, seen);
                    }

                    if (ShellRedirectWriteRegex.IsMatch(segment))
                    {
                        AddDistinctBasicTool(WriteFile, results, seen);
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }
    }

    private static bool TryExtractFirstNonFlagSubcommand(string remainder, out string subcommand)
    {
        subcommand = string.Empty;
        if (string.IsNullOrWhiteSpace(remainder))
        {
            return false;
        }

        var parts = remainder.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            var token = parts[i].Trim('"', '\'');
            if (token is "-C" or "--git-dir" or "--work-tree" or "-c")
            {
                i++; // skip option argument
                continue;
            }

            if (token.StartsWith('-'))
            {
                continue;
            }

            subcommand = token.ToLowerInvariant();
            return true;
        }

        return false;
    }

    private static void InspectPythonCommandText(string remainder, List<string> results, HashSet<string> seen)
    {
        if (string.IsNullOrWhiteSpace(remainder))
        {
            return;
        }

        try
        {
            if (PythonListDirRegex.IsMatch(remainder))
            {
                AddDistinctBasicTool(ListDirectory, results, seen);
            }

            if (PythonSearchRegex.IsMatch(remainder))
            {
                AddDistinctBasicTool(SearchFile, results, seen);
            }

            if (PythonReadFileRegex.IsMatch(remainder))
            {
                AddDistinctBasicTool(ReadFile, results, seen);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void AddDistinctBasicTool(string tool, List<string> results, HashSet<string> seen)
    {
        if (seen.Add(tool))
        {
            results.Add(tool);
        }
    }

    private static IEnumerable<string> SplitShellSegments(string commandText)
    {
        var current = new System.Text.StringBuilder();
        bool inSingle = false;
        bool inDouble = false;

        for (int i = 0; i < commandText.Length; i++)
        {
            char ch = commandText[i];

            if (ch == '\'' && !inDouble)
            {
                inSingle = !inSingle;
                current.Append(ch);
                continue;
            }

            if (ch == '"' && !inSingle)
            {
                inDouble = !inDouble;
                current.Append(ch);
                continue;
            }

            if (!inSingle && !inDouble)
            {
                if (ch is ';' or '|' or '\r' or '\n')
                {
                    if (ch == '|' && i + 1 < commandText.Length && commandText[i + 1] == '|')
                    {
                        i++;
                    }

                    if (current.Length > 0)
                    {
                        yield return current.ToString();
                        current.Clear();
                    }
                    continue;
                }

                if (ch == '&' && i + 1 < commandText.Length && commandText[i + 1] == '&')
                {
                    i++;
                    if (current.Length > 0)
                    {
                        yield return current.ToString();
                        current.Clear();
                    }
                    continue;
                }
            }

            current.Append(ch);
        }

        if (current.Length > 0)
        {
            yield return current.ToString();
        }
    }

    private static bool TryExtractLeadingCommandToken(string segment, out string token, out string remainder)
    {
        token = string.Empty;
        remainder = string.Empty;

        int i = 0;
        while (i < segment.Length && char.IsWhiteSpace(segment[i])) i++;

        // Skip leading call operator '&' or dot-sourcing '.'
        while (i < segment.Length && (segment[i] == '&' || segment[i] == '@'))
        {
            i++;
            while (i < segment.Length && char.IsWhiteSpace(segment[i])) i++;
        }

        while (i < segment.Length)
        {
            int start = i;
            if (segment[i] is '"' or '\'')
            {
                char quote = segment[i++];
                while (i < segment.Length && segment[i] != quote) i++;
                token = segment.Substring(start + 1, Math.Max(0, i - start - 1));
                if (i < segment.Length && segment[i] == quote) i++;
            }
            else
            {
                while (i < segment.Length && !char.IsWhiteSpace(segment[i])) i++;
                token = segment[start..i];
            }

            // Skip inline environment variable assignments (e.g. FOO=bar cmd)
            if (token.Contains('=') && !token.Contains('\\') && !token.Contains('/'))
            {
                while (i < segment.Length && char.IsWhiteSpace(segment[i])) i++;
                continue;
            }

            remainder = i < segment.Length ? segment[i..].TrimStart() : string.Empty;
            return !string.IsNullOrWhiteSpace(token);
        }

        return false;
    }

    private static string StripExeAndPath(string token)
    {
        var unquoted = token.Trim().Trim('"', '\'');
        var slashIdx = Math.Max(unquoted.LastIndexOf('\\'), unquoted.LastIndexOf('/'));
        var file = slashIdx >= 0 ? unquoted[(slashIdx + 1)..] : unquoted;
        if (file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            file.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) ||
            file.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
            file.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            file = file[..^4];
        }

        return file.ToLowerInvariant();
    }

    private static bool TryExtractNestedShellPayload(string shellName, string remainder, out string payload)
    {
        payload = string.Empty;
        if (string.IsNullOrWhiteSpace(remainder))
        {
            return false;
        }

        var span = remainder.AsSpan().TrimStart();
        if (shellName == "cmd")
        {
            int idx = remainder.IndexOf("/c", StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                idx = remainder.IndexOf("/k", StringComparison.OrdinalIgnoreCase);
            }

            if (idx >= 0 && idx + 2 < remainder.Length)
            {
                payload = UnwrapOuterQuotes(remainder[(idx + 2)..].Trim());
                return !string.IsNullOrWhiteSpace(payload);
            }

            return false;
        }

        if (shellName is "bash" or "sh" or "zsh")
        {
            try
            {
                var match = PosixShellCommandRegex().Match(remainder);
                if (match.Success)
                {
                    payload = UnwrapOuterQuotes(match.Groups[1].Value.Trim());
                    return !string.IsNullOrWhiteSpace(payload);
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }

            return false;
        }

        // powershell / pwsh: look for -Command / -c followed by command payload (if not -EncodedCommand which evaluator decodes separately)
        try
        {
            var psMatch = PowerShellCommandRegex().Match(remainder);
            if (psMatch.Success)
            {
                payload = UnwrapOuterQuotes(psMatch.Groups[1].Value.Trim());
                return !string.IsNullOrWhiteSpace(payload);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return false;
    }

    private static string UnwrapOuterQuotes(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.Length >= 2 &&
            ((trimmed[0] == '"' && trimmed[^1] == '"') || (trimmed[0] == '\'' && trimmed[^1] == '\'')))
        {
            return trimmed[1..^1];
        }

        return trimmed;
    }

    public static bool IsInsideClassRuleFolder(string? workspaceRoot, string? targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        var normalized = targetPath.Trim().Replace('/', '\\');
        if (normalized.Equals(AgentRulesFolderName, StringComparison.OrdinalIgnoreCase) ||
            normalized.StartsWith($@"{AgentRulesFolderName}\", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains($@"\{AgentRulesFolderName}\", StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith($@"\{AgentRulesFolderName}", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(workspaceRoot))
        {
            try
            {
                var classRoot = PolicyEngine.NormalizeWindowsPath(Path.Combine(workspaceRoot.Trim(), AgentRulesFolderName));
                var candidate = PolicyEngine.NormalizeWindowsPath(
                    Path.IsPathFullyQualified(normalized)
                        ? Path.GetFullPath(normalized)
                        : Path.GetFullPath(Path.Combine(workspaceRoot.Trim(), normalized)));

                return candidate == classRoot || candidate.StartsWith($"{classRoot}\\", StringComparison.Ordinal);
            }
            catch
            {
            }
        }

        return false;
    }
}
