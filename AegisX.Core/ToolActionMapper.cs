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
public static class ToolActionMapper
{
    public const string ReadFile = "read_file";
    public const string ListDirectory = "list_directory";
    public const string SearchFile = "search_file";
    public const string WriteFile = "write_file";
    public const string DeleteFile = "delete_file";
    public const string ExecuteCommand = "execute_command";
    public const string FetchUrl = "fetch_url";
    public const string DelegateAgent = "delegate_agent";
    public const string PreInvocationTool = "__pre_invocation__";

    public static readonly IReadOnlyList<string> BasicRuleTools =
    [
        ReadFile,
        ListDirectory,
        SearchFile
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
            WriteFile => PolicyRuleDecision.Ask,
            ExecuteCommand => PolicyRuleDecision.Ask,
            FetchUrl => PolicyRuleDecision.Ask,
            DelegateAgent => PolicyRuleDecision.Allow,
            _ => PolicyRuleDecision.Ask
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
            ReadFile => $"AegisX is blocking this folder ('{pathDisplay}') for read access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            ListDirectory => $"AegisX is blocking this folder ('{pathDisplay}') for directory listing access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            SearchFile => $"AegisX is blocking this folder ('{pathDisplay}') for file search access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
            ExecuteCommand => $"AegisX is blocking this folder ('{pathDisplay}') for command execution access while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder so you cannot inspect or describe its contents.",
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
        InspectShellTextRecursive(rawCommand, depth: 0, results, seen);
        return results;
    }

    private static void InspectShellTextRecursive(
        string commandText,
        int depth,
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
                    InspectShellTextRecursive(nestedPayload, depth + 1, results, seen);
                }

                if (cleanToken is "select-string" or "sls" or "findstr" or "rg" or "ripgrep" or "grep" or "egrep" or "fgrep" or "ag" or "ack" or "where" or "where.exe")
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

            try
            {
                if (DotNetDirectoryListRegex.IsMatch(segment))
                {
                    AddDistinctBasicTool(ListDirectory, results, seen);
                }

                if (DotNetFileReadRegex.IsMatch(segment))
                {
                    AddDistinctBasicTool(ReadFile, results, seen);
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }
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
            var match = Regex.Match(remainder, @"(?:^|\s)-[a-z]*c\s+(.*)$", RegexOptions.IgnoreCase);
            if (match.Success)
            {
                payload = UnwrapOuterQuotes(match.Groups[1].Value.Trim());
                return !string.IsNullOrWhiteSpace(payload);
            }

            return false;
        }

        // powershell / pwsh: look for -Command / -c followed by command payload (if not -EncodedCommand which evaluator decodes separately)
        var psMatch = Regex.Match(remainder, @"(?:^|\s)-(?:Command|c)\s+(.*)$", RegexOptions.IgnoreCase);
        if (psMatch.Success)
        {
            payload = UnwrapOuterQuotes(psMatch.Groups[1].Value.Trim());
            return !string.IsNullOrWhiteSpace(payload);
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
