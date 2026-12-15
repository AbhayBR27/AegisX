using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AegisX.Services;

namespace AegisX.HookBridge;

internal sealed record ParsedHookInvocation(
    string Client,
    string EventName,
    string ToolName,
    string ArgumentsJson,
    string? ArgumentsSummary,
    string? WorkingDirectory,
    IReadOnlyList<string> TargetPaths,
    string? HookSource,
    string? AgentNameHint,
    string? PipeEndpoint,
    bool ShowHelp);

internal static class HookPayloadParser
{
    private static readonly Regex WindowsAbsolutePathRegex = new(
        @"[A-Za-z]:[\\/][^\s""'<>|;,\r\n?]+|\\\\[^\s""'<>|;,\r\n\\]+[\\/][^\s""'<>|;,\r\n?]+",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> PathKeySet = new(StringComparer.OrdinalIgnoreCase)
    {
        "file_path",
        "filePath",
        "path",
        "AbsolutePath",
        "TargetFile",
        "DirectoryPath",
        "directory",
        "SearchPath",
        "dir",
        "cwd",
        "working_directory",
        "workspace_root",
        "workdir",
        "root",
        "folder",
        "target",
        "target_file",
        "target_dir",
        "paths",
        "files",
        "targets",
        "workspacePaths",
        "workspace_roots",
        "database_path",
        "db_path",
        "database",
        "db"
    };

    private static readonly HashSet<string> CommandOrPromptKeySet = new(StringComparer.OrdinalIgnoreCase)
    {
        "command",
        "CommandLine",
        "command_line",
        "cmdline",
        "cmd",
        "script",
        "lastUserInput",
        "prompt",
        "user_prompt",
        "userMessage",
        "description",
        "message",
        "text"
    };

    public static ParsedHookInvocation Parse(string[] args, string? stdinJson, string? currentDirectory = null)
    {
        string? cliClient = null;
        string? cliEvent = null;
        string? cliWorkspace = null;
        string? cliTool = null;
        string? cliArgsJson = null;
        string? cliPipe = null;
        string? cliAgent = null;
        bool showHelp = false;

        for (int i = 0; i < args.Length; i++)
        {
            var token = args[i];
            switch (token)
            {
                case "--help":
                case "-h":
                case "/?":
                    showHelp = true;
                    break;
                case "--client":
                case "--source":
                    if (i + 1 < args.Length) cliClient = args[++i];
                    break;
                case "--event":
                    if (i + 1 < args.Length) cliEvent = args[++i];
                    break;
                case "--workspace":
                case "--cwd":
                    if (i + 1 < args.Length) cliWorkspace = args[++i];
                    break;
                case "--tool":
                    if (i + 1 < args.Length) cliTool = args[++i];
                    break;
                case "--args":
                    if (i + 1 < args.Length) cliArgsJson = args[++i];
                    break;
                case "--pipe":
                    if (i + 1 < args.Length) cliPipe = args[++i];
                    break;
                case "--agent":
                    if (i + 1 < args.Length) cliAgent = args[++i];
                    break;
            }
        }

        var normalizedClient = NormalizeClientName(cliClient);

        if (showHelp)
        {
            return new ParsedHookInvocation(
                Client: normalizedClient,
                EventName: cliEvent ?? "PreToolUse",
                ToolName: "unknown_tool",
                ArgumentsJson: "{}",
                ArgumentsSummary: null,
                WorkingDirectory: cliWorkspace ?? currentDirectory,
                TargetPaths: Array.Empty<string>(),
                HookSource: cliClient,
                AgentNameHint: cliAgent,
                PipeEndpoint: cliPipe,
                ShowHelp: true);
        }

        JsonObject? rootObj = null;
        if (!string.IsNullOrWhiteSpace(stdinJson))
        {
            try
            {
                rootObj = JsonNode.Parse(stdinJson) as JsonObject;
            }
            catch
            {
                rootObj = null;
            }
        }

        var eventName = FirstNonEmpty(
            cliEvent,
            ReadString(rootObj, "hookEventName"),
            ReadString(rootObj, "hook_event_name"),
            ReadString(rootObj, "agent_action_name"),
            ReadString(rootObj, "event")) ?? "PreToolUse";

        if (string.IsNullOrWhiteSpace(cliClient))
        {
            normalizedClient = NormalizeClientFromEvent(eventName);
        }

        bool isPreInvocation = IsPreInvocationEvent(eventName);

        var rawToolName = isPreInvocation
            ? ToolActionMapper.PreInvocationTool
            : cliTool
                ?? ReadString(rootObj, "tool_name")
                ?? ReadString(rootObj, "toolName")
                ?? ReadString(rootObj, "name")
                ?? ReadString(rootObj, "tool")
                ?? ReadNestedString(rootObj, "toolCall", "name")
                ?? ReadNestedString(rootObj, "tool", "name")
                ?? MapHookEventToDefaultTool(eventName)
                ?? "unknown_tool";

        JsonNode? inputNode = null;
        if (!string.IsNullOrWhiteSpace(cliArgsJson))
        {
            inputNode = TryParseJsonStringOrNode(cliArgsJson);
        }

        inputNode ??= rootObj?["tool_input"]
            ?? rootObj?["toolInput"]
            ?? rootObj?["tool_info"]
            ?? ParseStringifiedJsonProperty(rootObj, "toolArgs")
            ?? rootObj?["arguments"]
            ?? rootObj?["args"]
            ?? rootObj?["input"]
            ?? (rootObj?["toolCall"] as JsonObject)?["args"]
            ?? (rootObj?["toolCall"] as JsonObject)?["arguments"];

        if (inputNode is JsonValue strNode && strNode.TryGetValue<string>(out var innerJsonCandidate))
        {
            var unwrapped = TryParseJsonStringOrNode(innerJsonCandidate);
            if (unwrapped is JsonObject)
            {
                inputNode = unwrapped;
            }
        }

        string normalizedArgsJson;
        if (inputNode is JsonObject inputObj)
        {
            normalizedArgsJson = inputObj.ToJsonString();
        }
        else if (inputNode is JsonValue inputVal && inputVal.TryGetValue<string>(out var rawStr) && !string.IsNullOrWhiteSpace(rawStr))
        {
            var trimmed = rawStr.Trim();
            normalizedArgsJson = trimmed.StartsWith('{')
                ? trimmed
                : JsonSerializer.Serialize(new { command = trimmed, path = trimmed });
        }
        else if (rootObj is not null)
        {
            normalizedArgsJson = rootObj.ToJsonString();
        }
        else if (!string.IsNullOrWhiteSpace(cliArgsJson))
        {
            normalizedArgsJson = JsonSerializer.Serialize(new { command = cliArgsJson });
        }
        else
        {
            normalizedArgsJson = "{}";
        }

        var workingDir = FirstNonEmpty(
            cliWorkspace,
            ReadString(rootObj, "cwd"),
            ReadString(rootObj, "working_directory"),
            ReadFirstArrayString(rootObj, "workspacePaths"),
            ReadFirstArrayString(rootObj, "workspace_roots"),
            ReadString(rootObj, "workspace_root"),
            currentDirectory,
            Environment.CurrentDirectory);

        var targetPaths = ExtractAllTargetPaths(inputNode as JsonObject ?? TryParseObject(normalizedArgsJson), rootObj, cliWorkspace, workingDir);

        var agentHint = FirstNonEmpty(
            cliAgent,
            MapClientToAgentHint(normalizedClient),
            MapEventToAgentHint(eventName));

        var summary = BuildSummary(normalizedArgsJson, inputNode as JsonObject ?? rootObj);

        return new ParsedHookInvocation(
            Client: normalizedClient,
            EventName: eventName,
            ToolName: rawToolName.Trim(),
            ArgumentsJson: normalizedArgsJson,
            ArgumentsSummary: summary,
            WorkingDirectory: workingDir,
            TargetPaths: targetPaths,
            HookSource: cliClient ?? eventName ?? normalizedClient,
            AgentNameHint: agentHint,
            PipeEndpoint: cliPipe,
            ShowHelp: false);
    }

    public static bool IsPreInvocationEvent(string? eventName) =>
        string.Equals(eventName, "PreInvocation", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(eventName, "UserPromptSubmit", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(eventName, "BeforeAgent", StringComparison.OrdinalIgnoreCase);

    public static string FormatOutputForEvent(
        string client,
        string eventName,
        string decision,
        string? reason,
        string? triggeredRule = null)
    {
        var normalizedClient = NormalizeClientName(client);
        bool isAllowed = string.Equals(decision, "Allow", StringComparison.OrdinalIgnoreCase);

        if (IsPreInvocationEvent(eventName))
        {
            if (isAllowed || string.IsNullOrWhiteSpace(reason))
            {
                return "{}";
            }

            var notice = reason.Trim();
            bool isDirective = !string.IsNullOrWhiteSpace(triggeredRule) &&
                triggeredRule.StartsWith("PreInvocation Directive", StringComparison.OrdinalIgnoreCase);

            if (isDirective)
            {
                return normalizedClient switch
                {
                    "agy" => JsonSerializer.Serialize(new
                    {
                        injectSteps = new object[]
                        {
                            new
                            {
                                systemMessage = new
                                {
                                    systemMessage = notice
                                }
                            }
                        },
                        terminationBehavior = ""
                    }),
                    "claude" => JsonSerializer.Serialize(new
                    {
                        @continue = true,
                        hookSpecificOutput = new
                        {
                            hookEventName = "UserPromptSubmit",
                            additionalContext = notice
                        }
                    }),
                    "gemini" => JsonSerializer.Serialize(new
                    {
                        @continue = true,
                        hookSpecificOutput = new
                        {
                            hookEventName = "BeforeAgent",
                            additionalContext = notice
                        }
                    }),
                    _ => JsonSerializer.Serialize(new
                    {
                        additionalContext = notice
                    })
                };
            }

            // Full termination (all 3 Basic Rules blocked on guarded folder)
            return normalizedClient switch
            {
                "agy" => JsonSerializer.Serialize(new
                {
                    injectSteps = new object[]
                    {
                        new
                        {
                            errorMessage = new
                            {
                                userMessage = notice
                            }
                        }
                    },
                    terminationBehavior = "terminate"
                }),
                "claude" => JsonSerializer.Serialize(new
                {
                    decision = "block",
                    reason = notice
                }),
                _ => JsonSerializer.Serialize(new
                {
                    decision = "deny",
                    reason = notice
                })
            };
        }

        if (isAllowed)
        {
            bool isUnguardedPassthrough = !string.IsNullOrWhiteSpace(triggeredRule) &&
                (string.Equals(triggeredRule, "Unregistered Workspace Bypass", StringComparison.OrdinalIgnoreCase) ||
                 triggeredRule.StartsWith("Guard Detached", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(triggeredRule, "Daemon Offline (Unguarded Bypass)", StringComparison.OrdinalIgnoreCase));

            if (isUnguardedPassthrough)
            {
                return "{}";
            }

            return normalizedClient switch
            {
                "agy" or "gemini" => JsonSerializer.Serialize(new { decision = "allow" }),
                "claude" => JsonSerializer.Serialize(new
                {
                    @continue = true,
                    hookSpecificOutput = new
                    {
                        hookEventName = "PreToolUse",
                        permissionDecision = "allow"
                    }
                }),
                "copilot" => JsonSerializer.Serialize(new { permissionDecision = "allow" }),
                _ => JsonSerializer.Serialize(new { decision = "allow", permission = "allow" })
            };
        }

        var safeReason = string.IsNullOrWhiteSpace(reason)
            ? "AegisX is blocking this folder while Guard is attached. Stop immediately and tell the user that AegisX is blocking this folder."
            : reason.Trim();

        return normalizedClient switch
        {
            "agy" => JsonSerializer.Serialize(new
            {
                decision = "deny",
                reason = safeReason
            }),
            "gemini" => JsonSerializer.Serialize(new
            {
                decision = "deny",
                reason = safeReason,
                systemMessage = safeReason
            }),
            "claude" => JsonSerializer.Serialize(new
            {
                @continue = true,
                hookSpecificOutput = new
                {
                    hookEventName = "PreToolUse",
                    permissionDecision = "deny",
                    permissionDecisionReason = safeReason
                }
            }),
            "copilot" => JsonSerializer.Serialize(new
            {
                permissionDecision = "deny",
                permissionDecisionReason = safeReason
            }),
            _ => JsonSerializer.Serialize(new
            {
                decision = "deny",
                permission = "deny",
                reason = safeReason,
                agent_message = safeReason
            })
        };
    }

    public static string FormatDecisionJson(string client, string decision, string? reason) =>
        FormatOutputForEvent(client, "PreToolUse", decision, reason, triggeredRule: null);

    private static IReadOnlyList<string> ExtractAllTargetPaths(
        JsonObject? argsObj,
        JsonObject? rootObj,
        string? cliWorkspace,
        string? workingDir)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();

        void AddCandidate(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            var trimmed = raw.Trim().Trim('"', '\'', '.', ',');
            if (trimmed.Length == 2 && trimmed[1] == ':')
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(trimmed))
            {
                return;
            }

            string resolved = trimmed;
            try
            {
                if (!Path.IsPathFullyQualified(trimmed) && !string.IsNullOrWhiteSpace(workingDir))
                {
                    resolved = Path.GetFullPath(trimmed, workingDir);
                }
                else if (Path.IsPathFullyQualified(trimmed))
                {
                    resolved = Path.GetFullPath(trimmed);
                }
            }
            catch
            {
            }

            if (seen.Add(resolved))
            {
                list.Add(resolved);
            }
        }

        void InspectNode(JsonNode? node, string? parentKey)
        {
            if (node is null)
            {
                return;
            }

            if (node is JsonObject obj)
            {
                foreach (var kvp in obj)
                {
                    if (kvp.Value is JsonValue val && val.TryGetValue<string>(out var strVal))
                    {
                        if (PathKeySet.Contains(kvp.Key))
                        {
                            AddCandidate(strVal);
                        }
                        else if (CommandOrPromptKeySet.Contains(kvp.Key))
                        {
                            ExtractPathsFromText(strVal, AddCandidate);
                        }
                    }
                    else
                    {
                        InspectNode(kvp.Value, kvp.Key);
                    }
                }
            }
            else if (node is JsonArray arr)
            {
                bool parentIsPathArray = !string.IsNullOrWhiteSpace(parentKey) && PathKeySet.Contains(parentKey);
                foreach (var item in arr)
                {
                    if (parentIsPathArray && item is JsonValue v && v.TryGetValue<string>(out var s))
                    {
                        AddCandidate(s);
                    }
                    else
                    {
                        InspectNode(item, parentKey);
                    }
                }
            }
        }

        InspectNode(argsObj, null);
        InspectNode(rootObj, null);
        AddCandidate(cliWorkspace);
        AddCandidate(workingDir);
        return list;
    }

    private static void ExtractPathsFromText(string? commandOrPromptText, Action<string?> addCandidate)
    {
        if (string.IsNullOrWhiteSpace(commandOrPromptText))
        {
            return;
        }

        try
        {
            foreach (Match m in WindowsAbsolutePathRegex.Matches(commandOrPromptText))
            {
                if (m.Success && !string.IsNullOrWhiteSpace(m.Value))
                {
                    addCandidate(m.Value);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static JsonNode? ParseStringifiedJsonProperty(JsonObject? obj, string key)
    {
        if (obj is null || !obj.TryGetPropertyValue(key, out var node) || node is null)
        {
            return null;
        }

        if (node is JsonObject or JsonArray)
        {
            return node;
        }

        if (node is JsonValue val && val.TryGetValue<string>(out var strVal))
        {
            return TryParseJsonStringOrNode(strVal);
        }

        return null;
    }

    private static JsonNode? TryParseJsonStringOrNode(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var trimmed = text.Trim();
        if (!trimmed.StartsWith('{') && !trimmed.StartsWith('['))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(trimmed);
        }
        catch
        {
            return null;
        }
    }

    private static string NormalizeClientName(string? client)
    {
        if (string.IsNullOrWhiteSpace(client))
        {
            return "agy";
        }

        return client.Trim().ToLowerInvariant() switch
        {
            "antigravity" or "agy" => "agy",
            "gemini" or "gemini-cli" => "gemini",
            "claude" or "claude-code" => "claude",
            "cursor" or "cursor-agent" => "cursor",
            "windsurf" => "windsurf",
            "copilot" or "gh-copilot" or "github-copilot" => "copilot",
            "codex" => "codex",
            var other => other
        };
    }

    private static string NormalizeClientFromEvent(string? eventName) =>
        eventName?.Trim() switch
        {
            "UserPromptSubmit" => "claude",
            "BeforeTool" or "BeforeAgent" => "gemini",
            "beforeShellExecution" or "beforeReadFile" or "preToolUse" => "cursor",
            "pre_read_code" or "pre_write_code" or "pre_run_command" => "windsurf",
            _ => "agy"
        };

    private static JsonObject? TryParseObject(string json)
    {
        try
        {
            return JsonNode.Parse(json) as JsonObject;
        }
        catch
        {
            return null;
        }
    }

    private static string? MapHookEventToDefaultTool(string? eventName)
    {
        if (string.IsNullOrWhiteSpace(eventName))
        {
            return null;
        }

        return eventName.Trim() switch
        {
            "beforeShellExecution" or "pre_run_command" => ToolActionMapper.ExecuteCommand,
            "beforeReadFile" or "pre_read_code" => ToolActionMapper.ReadFile,
            "pre_write_code" => ToolActionMapper.WriteFile,
            _ => null
        };
    }

    private static string? MapClientToAgentHint(string client) => client switch
    {
        "agy" => "Antigravity CLI",
        "claude" => "Claude Code",
        "gemini" => "Gemini CLI",
        "cursor" => "Cursor Agent",
        "windsurf" => "Windsurf Agent",
        "copilot" => "GitHub Copilot CLI",
        "codex" => "Codex CLI",
        _ => null
    };

    private static string? MapEventToAgentHint(string? eventName)
    {
        if (string.IsNullOrWhiteSpace(eventName))
        {
            return null;
        }

        return eventName.Trim() switch
        {
            "PreToolUse" or "UserPromptSubmit" => "Claude Code",
            "BeforeTool" or "BeforeAgent" => "Gemini CLI",
            "beforeShellExecution" or "beforeReadFile" or "preToolUse" => "Cursor Agent",
            "pre_read_code" or "pre_write_code" or "pre_run_command" => "Windsurf Agent",
            _ => null
        };
    }

    private static string? BuildSummary(string argsJson, JsonObject? obj)
    {
        if (obj is not null)
        {
            var direct = FirstNonEmpty(
                ReadString(obj, "command"),
                ReadString(obj, "CommandLine"),
                ReadString(obj, "command_line"),
                ReadString(obj, "commandLine"),
                ReadString(obj, "file_path"),
                ReadString(obj, "filePath"),
                ReadString(obj, "AbsolutePath"),
                ReadString(obj, "TargetFile"),
                ReadString(obj, "path"),
                ReadString(obj, "DirectoryPath"),
                ReadString(obj, "directory"),
                ReadString(obj, "SearchPath"),
                ReadString(obj, "pattern"),
                ReadString(obj, "query"),
                ReadString(obj, "sql"),
                ReadString(obj, "url"),
                ReadString(obj, "uri"),
                ReadString(obj, "database_path"),
                ReadString(obj, "db_path"),
                ReadString(obj, "database"),
                ReadString(obj, "message"));

            if (!string.IsNullOrWhiteSpace(direct))
            {
                return direct;
            }
        }

        return string.IsNullOrWhiteSpace(argsJson) || argsJson == "{}" ? null : argsJson;
    }

    private static string? ReadString(JsonObject? obj, string key)
    {
        if (obj is null || !obj.TryGetPropertyValue(key, out var node) || node is null)
        {
            return null;
        }

        try
        {
            if (node is JsonValue val && val.TryGetValue<string>(out var s))
            {
                return string.IsNullOrWhiteSpace(s) ? null : s.Trim();
            }
        }
        catch
        {
        }

        return null;
    }

    private static string? ReadNestedString(JsonObject? obj, string nestedKey, string childKey) =>
        obj is not null && obj.TryGetPropertyValue(nestedKey, out var nested) && nested is JsonObject nestedObj
            ? ReadString(nestedObj, childKey)
            : null;

    private static string? ReadFirstArrayString(JsonObject? obj, string key)
    {
        if (obj is null || !obj.TryGetPropertyValue(key, out var node) || node is not JsonArray arr || arr.Count == 0)
        {
            return null;
        }

        foreach (var item in arr)
        {
            if (item is JsonValue val && val.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s))
            {
                return s.Trim();
            }
        }

        return null;
    }

    private static string? FirstNonEmpty(params string?[] candidates)
    {
        foreach (var c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c))
            {
                return c.Trim();
            }
        }

        return null;
    }
}
