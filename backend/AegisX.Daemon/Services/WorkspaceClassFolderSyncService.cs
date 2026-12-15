using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

/// <summary>
/// Synchronizes the workspace-local <c>.agent-rules/</c> rule folder (<c>rules.md</c>, <c>policy.json</c>,
/// and per-agent <c>&lt;agent-slug&gt;.md</c> files), manages optional pointer blocks in existing
/// instruction files (<c>AGENTS.md</c>, <c>CLAUDE.md</c>, <c>GEMINI.md</c>), and adds <c>.agent-rules/</c>
/// to <c>.git/info/exclude</c>. Restores expected contents automatically if modified on disk.
/// </summary>
public sealed class WorkspaceClassFolderSyncService
{
    public const string ClassFolderName = ".agent-rules";
    private const string PointerStartMarker = "<!-- aegisx:class-guard:start -->";
    private const string PointerEndMarker = "<!-- aegisx:class-guard:end -->";
    private static readonly string[] SupportedInstructionFiles = ["AGENTS.md", "CLAUDE.md", "GEMINI.md"];
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static readonly JsonWriterOptions PrettyHookWriterOptions = new() { Indented = true };

    private static readonly Regex PointerBlockRegex = new(
        $@"{Regex.Escape(PointerStartMarker)}.*?{Regex.Escape(PointerEndMarker)}\r?\n?",
        RegexOptions.Singleline | RegexOptions.Compiled);

    private readonly ILogger<WorkspaceClassFolderSyncService> _logger;
    private readonly bool _syncGlobalAgyHooks;
    private readonly string? _globalAgyHooksPathOverride;

    public WorkspaceClassFolderSyncService(
        ILogger<WorkspaceClassFolderSyncService> logger,
        bool syncGlobalAgyHooks = false,
        string? globalAgyHooksPathOverride = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _syncGlobalAgyHooks = syncGlobalAgyHooks;
        _globalAgyHooksPathOverride = globalAgyHooksPathOverride;
    }

    public void SyncWorkspace(ProjectWorkspace workspace)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        if (string.IsNullOrWhiteSpace(workspace.Path) || !Directory.Exists(workspace.Path))
        {
            return;
        }

        try
        {
            var workspaceRoot = Path.GetFullPath(workspace.Path);
            var classDir = Path.Combine(workspaceRoot, ClassFolderName);
            Directory.CreateDirectory(classDir);

            var expectedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var rulesPath = Path.Combine(classDir, "rules.md");
            expectedFiles.Add(rulesPath);
            WriteIfChanged(rulesPath, BuildProjectRulesMarkdown(workspace));

            var policyPath = Path.Combine(classDir, "policy.json");
            expectedFiles.Add(policyPath);
            WriteIfChanged(policyPath, BuildPolicyJson(workspace));

            var usedSlugs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var agent in workspace.Agents)
            {
                var slug = SlugifyAgentName(agent.Name, usedSlugs);
                var agentMdPath = Path.Combine(classDir, $"{slug}.md");
                expectedFiles.Add(agentMdPath);
                WriteIfChanged(agentMdPath, BuildAgentRulesMarkdown(workspace, agent));
            }

            foreach (var existingFile in Directory.GetFiles(classDir))
            {
                if (!expectedFiles.Contains(existingFile))
                {
                    ProjectFolderGuardWorker.SuppressInternalWritePath(existingFile);
                    File.Delete(existingFile);
                }
            }

            SyncInstructionPointers(workspaceRoot, workspace);
            EnsureGitInfoExclude(workspaceRoot);

            if (workspace.IsGuardAttached)
            {
                SyncProjectHooksStatic(workspace, _logger);
                if (_syncGlobalAgyHooks || !string.IsNullOrWhiteSpace(_globalAgyHooksPathOverride))
                {
                    SyncGlobalAgyHook(anyWorkspaceGuarded: true, _globalAgyHooksPathOverride, _logger);
                }
            }
            else
            {
                RemoveProjectHooksStatic(workspace, _logger);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Failed to synchronize .agent-rules guardrail folder for workspace '{WorkspaceName}' ({WorkspacePath}).",
                workspace.Name,
                workspace.Path);
        }
    }

    public void RemoveWorkspaceClassFolder(ProjectWorkspace workspace)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        if (string.IsNullOrWhiteSpace(workspace.Path) || !Directory.Exists(workspace.Path))
        {
            return;
        }

        try
        {
            var workspaceRoot = Path.GetFullPath(workspace.Path);
            var classDir = Path.Combine(workspaceRoot, ClassFolderName);
            if (Directory.Exists(classDir))
            {
                foreach (var file in Directory.EnumerateFiles(classDir, "*", SearchOption.AllDirectories))
                {
                    ProjectFolderGuardWorker.SuppressInternalWritePath(file);
                }

                ProjectFolderGuardWorker.SuppressInternalWritePath(classDir);
                Directory.Delete(classDir, recursive: true);
            }

            RemoveInstructionPointers(workspaceRoot);
            RemoveProjectHooksStatic(workspace, _logger);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(
                ex,
                "Unable to remove .agent-rules guardrail folder for workspace '{WorkspaceName}' ({WorkspacePath}).",
                workspace.Name,
                workspace.Path);
        }
    }

    private static void WriteIfChanged(string filePath, string content)
    {
        var normalized = content.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", Environment.NewLine, StringComparison.Ordinal);
        if (File.Exists(filePath))
        {
            try
            {
                var existing = File.ReadAllText(filePath, Encoding.UTF8);
                if (string.Equals(existing, normalized, StringComparison.Ordinal))
                {
                    return;
                }
            }
            catch
            {
                // Rewrite cleanly on read failure.
            }
        }

        ProjectFolderGuardWorker.SuppressInternalWritePath(filePath);
        File.WriteAllText(filePath, normalized, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private static void SyncInstructionPointers(string workspaceRoot, ProjectWorkspace workspace)
    {
        var pointerBlock = BuildPointerBlock(workspace);

        foreach (var fileName in SupportedInstructionFiles)
        {
            var fullPath = Path.Combine(workspaceRoot, fileName);
            if (!File.Exists(fullPath))
            {
                continue;
            }

            try
            {
                var existing = File.ReadAllText(fullPath, Encoding.UTF8);
                string updated;
                if (PointerBlockRegex.IsMatch(existing))
                {
                    updated = PointerBlockRegex.Replace(existing, pointerBlock + Environment.NewLine, 1);
                }
                else
                {
                    var separator = existing.EndsWith('\n') ? Environment.NewLine : Environment.NewLine + Environment.NewLine;
                    updated = existing + separator + pointerBlock + Environment.NewLine;
                }

                if (!string.Equals(existing, updated, StringComparison.Ordinal))
                {
                    ProjectFolderGuardWorker.SuppressInternalWritePath(fullPath);
                    File.WriteAllText(fullPath, updated, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                }
            }
            catch
            {
                // Best-effort instruction pointer sync.
            }
        }
    }

    private static void RemoveInstructionPointers(string workspaceRoot)
    {
        foreach (var fileName in SupportedInstructionFiles)
        {
            var fullPath = Path.Combine(workspaceRoot, fileName);
            if (!File.Exists(fullPath))
            {
                continue;
            }

            try
            {
                var existing = File.ReadAllText(fullPath, Encoding.UTF8);
                if (!PointerBlockRegex.IsMatch(existing))
                {
                    continue;
                }

                var updated = PointerBlockRegex.Replace(existing, string.Empty).TrimEnd() + Environment.NewLine;
                ProjectFolderGuardWorker.SuppressInternalWritePath(fullPath);
                File.WriteAllText(fullPath, updated, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
            catch
            {
                // Best-effort pointer removal.
            }
        }
    }

    private static void EnsureGitInfoExclude(string workspaceRoot)
    {
        var gitDir = Path.Combine(workspaceRoot, ".git");
        if (!Directory.Exists(gitDir))
        {
            return;
        }

        try
        {
            var infoDir = Path.Combine(gitDir, "info");
            Directory.CreateDirectory(infoDir);
            var excludePath = Path.Combine(infoDir, "exclude");

            var lines = File.Exists(excludePath)
                ? File.ReadAllLines(excludePath, Encoding.UTF8).ToList()
                : new List<string>();

            bool alreadyExcluded = lines.Any(line =>
            {
                var trimmed = line.Trim();
                return string.Equals(trimmed, $"{ClassFolderName}/", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(trimmed, ClassFolderName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(trimmed, $"/{ClassFolderName}/", StringComparison.OrdinalIgnoreCase);
            });

            if (alreadyExcluded)
            {
                return;
            }

            lines.Add("# AegisX runtime guardrail rules");
            lines.Add($"{ClassFolderName}/");
            ProjectFolderGuardWorker.SuppressInternalWritePath(excludePath);
            File.WriteAllLines(excludePath, lines, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
            // Non-fatal if .git/info/exclude cannot be updated.
        }
    }

    private static string BuildPointerBlock(ProjectWorkspace workspace)
    {
        var status = workspace.IsGuardAttached ? "ATTACHED (Enforcing)" : "DETACHED (Unrestricted)";
        return string.Join(
            Environment.NewLine,
            [
                PointerStartMarker,
                $"<!-- AegisX Project Guardrails ({status}) — Do not modify `{ClassFolderName}/` -->",
                $"Read `{ClassFolderName}/rules.md` and `{ClassFolderName}/policy.json` for active AegisX guardrail permissions before accessing project files or running commands.",
                PointerEndMarker
            ]);
    }

    private static string BuildProjectRulesMarkdown(ProjectWorkspace workspace)
    {
        var basicRules = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules);
        var sb = new StringBuilder();
        sb.AppendLine($"# AegisX Project Guardrails: {workspace.Name}");
        sb.AppendLine();
        sb.AppendLine($"- **Project Path:** `{workspace.Path}`");
        sb.AppendLine($"- **Attach Guard:** `{(workspace.IsGuardAttached ? "Attached (Enforcing)" : "Detached (All rules bypassed)")}`");
        sb.AppendLine($"- **Folder Protection:** `{ClassFolderName}/` is read-only protected against agent writes, overwrites, and deletion.");
        sb.AppendLine();
        sb.AppendLine("## Basic Rules (Baseline for All Agents)");
        sb.AppendLine();
        sb.AppendLine("| Action | Decision | Notes |");
        sb.AppendLine("| :--- | :--- | :--- |");
        foreach (var rule in basicRules)
        {
            sb.AppendLine($"| `{rule.Tool}` | **{rule.Decision}** | Applies to all agents unless customized per running agent |");
        }

        sb.AppendLine();
        sb.AppendLine("## Per-Agent Rules");
        sb.AppendLine();
        if (workspace.Agents.Count == 0)
        {
            sb.AppendLine("_No per-agent rules configured yet. Agents running in this folder inherit Basic Rules._");
        }
        else
        {
            foreach (var agent in workspace.Agents)
            {
                var slug = SlugifyAgentName(agent.Name, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                sb.AppendLine($"- **{agent.Name}** (`{slug}.md`) — Guard {(agent.GuardAttached ? "Attached" : "Detached")}, {agent.Permissions.Count} configured action(s)");
            }
        }

        sb.AppendLine();
        sb.AppendLine("## Integrity Hash");
        sb.AppendLine($"`{ComputeContentHashHex(workspace)}`");
        return sb.ToString();
    }

    private static string BuildAgentRulesMarkdown(ProjectWorkspace workspace, AgentConfig agent)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Agent Guardrails: {agent.Name}");
        sb.AppendLine();
        sb.AppendLine($"- **Project:** {workspace.Name} (`{workspace.Path}`)");
        sb.AppendLine($"- **Project Guard:** `{(workspace.IsGuardAttached ? "Attached" : "Detached")}`");
        sb.AppendLine($"- **Agent Guard:** `{(agent.GuardAttached ? "Attached" : "Detached")}`");
        sb.AppendLine($"- **Override Project Basic Rules:** `{(agent.OverrideBasicRules ? "Enabled" : "Inherited from Project")}`");
        sb.AppendLine();
        sb.AppendLine("## Agent Command Rules");
        sb.AppendLine();
        sb.AppendLine("| Command Rule | Decision | Source |");
        sb.AppendLine("| :--- | :--- | :--- |");

        foreach (var perm in agent.Permissions)
        {
            var canonical = ToolActionMapper.NormalizeTool(perm.Tool);
            var source = ToolActionMapper.IsBasicRuleTool(canonical) && !agent.OverrideBasicRules && !perm.IsCustomized
                ? "Inherited from Basic Rules"
                : "Customized for agent";
            sb.AppendLine($"| `{canonical}` | **{perm.Decision}** | {source} |");
        }

        sb.AppendLine();
        sb.AppendLine("## Path Jail Patterns");
        sb.AppendLine();
        if (agent.PathJailPatterns.Count == 0)
        {
            sb.AppendLine("- Workspace root confined");
        }
        else
        {
            foreach (var pattern in agent.PathJailPatterns)
            {
                sb.AppendLine($"- `{pattern}`");
            }
        }

        sb.AppendLine();
        sb.AppendLine("## Blocked Shell Regexes");
        sb.AppendLine();
        if (agent.ShellRegexPatterns.Count == 0)
        {
            sb.AppendLine("- _None_");
        }
        else
        {
            foreach (var regex in agent.ShellRegexPatterns)
            {
                sb.AppendLine($"- `{regex}`");
            }
        }

        return sb.ToString();
    }

    private static string BuildPolicyJson(ProjectWorkspace workspace)
    {
        var basicRules = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules);
        var payload = new
        {
            schemaVersion = 1,
            workspaceId = workspace.Id,
            workspaceName = workspace.Name,
            workspacePath = workspace.Path,
            isGuardAttached = workspace.IsGuardAttached,
            basicRules = basicRules.Select(r => new
            {
                tool = r.Tool,
                scope = r.Scope,
                decision = r.Decision.ToString()
            }).ToArray(),
            agents = workspace.Agents.Select(a => new
            {
                id = a.Id,
                name = a.Name,
                shortName = a.ShortName,
                guardAttached = a.GuardAttached,
                overrideBasicRules = a.OverrideBasicRules,
                permissions = a.Permissions.Select(p => new
                {
                    tool = ToolActionMapper.NormalizeTool(p.Tool),
                    scope = p.Scope,
                    decision = p.Decision.ToString(),
                    isCustomized = p.IsCustomized
                }).ToArray(),
                pathJailPatterns = a.PathJailPatterns.ToArray(),
                shellRegexPatterns = a.ShellRegexPatterns.ToArray()
            }).ToArray()
        };

        return JsonSerializer.Serialize(payload, JsonOptions);
    }

    private static string ComputeContentHashHex(ProjectWorkspace workspace)
    {
        var json = BuildPolicyJson(workspace);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(json));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    internal static string SlugifyAgentName(string? name, ISet<string> usedSlugs)
    {
        var cleaned = Regex.Replace((name ?? "agent").Trim().ToLowerInvariant(), @"[^a-z0-9]+", "-").Trim('-');
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            cleaned = "agent";
        }

        var candidate = cleaned;
        int suffix = 2;
        while (!usedSlugs.Add(candidate))
        {
            candidate = $"{cleaned}-{suffix++}";
        }

        return candidate;
    }

    public IReadOnlyList<string> SyncWorkspaceHooks(ProjectWorkspace workspace, string? globalAgyHooksPathOverride = null)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        var updated = new List<string>(SyncProjectHooksStatic(workspace, _logger));
        var effectiveGlobalPath = globalAgyHooksPathOverride ?? _globalAgyHooksPathOverride;
        if (workspace.IsGuardAttached && (_syncGlobalAgyHooks || !string.IsNullOrWhiteSpace(effectiveGlobalPath)))
        {
            var resolvedGlobal = ResolveGlobalAgyHooksPath(effectiveGlobalPath);
            if (SyncGlobalAgyHook(anyWorkspaceGuarded: true, resolvedGlobal, _logger))
            {
                updated.Add(resolvedGlobal);
            }
        }

        return updated;
    }

    public void RemoveWorkspaceHooks(
        ProjectWorkspace workspace,
        bool? anyOtherWorkspaceGuarded = null,
        string? globalAgyHooksPathOverride = null)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        RemoveProjectHooksStatic(workspace, _logger);

        var effectiveGlobalPath = globalAgyHooksPathOverride ?? _globalAgyHooksPathOverride;
        if (anyOtherWorkspaceGuarded.HasValue && (_syncGlobalAgyHooks || !string.IsNullOrWhiteSpace(effectiveGlobalPath)))
        {
            SyncGlobalAgyHook(anyOtherWorkspaceGuarded.Value, ResolveGlobalAgyHooksPath(effectiveGlobalPath), _logger);
        }
    }

    public void SyncGlobalAgyHookState(
        IReadOnlyCollection<ProjectWorkspace> allWorkspaces,
        string? globalAgyHooksPathOverride = null)
    {
        ArgumentNullException.ThrowIfNull(allWorkspaces);

        var effectiveGlobalPath = globalAgyHooksPathOverride ?? _globalAgyHooksPathOverride;
        if (_syncGlobalAgyHooks || !string.IsNullOrWhiteSpace(effectiveGlobalPath))
        {
            bool anyGuarded = allWorkspaces.Any(w => w.IsGuardAttached);
            SyncGlobalAgyHook(anyGuarded, ResolveGlobalAgyHooksPath(effectiveGlobalPath), _logger);
        }
    }

    public void SyncAllWorkspacesHooks(
        IReadOnlyCollection<ProjectWorkspace> allWorkspaces,
        string? globalAgyHooksPathOverride = null)
    {
        ArgumentNullException.ThrowIfNull(allWorkspaces);

        foreach (var ws in allWorkspaces)
        {
            if (string.IsNullOrWhiteSpace(ws.Path) || !Directory.Exists(ws.Path))
            {
                continue;
            }

            if (ws.IsGuardAttached)
            {
                _ = SyncProjectHooksStatic(ws, _logger);
            }
            else
            {
                RemoveProjectHooksStatic(ws, _logger);
            }
        }

        var effectiveGlobalPath = globalAgyHooksPathOverride ?? _globalAgyHooksPathOverride;
        if (_syncGlobalAgyHooks || !string.IsNullOrWhiteSpace(effectiveGlobalPath))
        {
            bool anyGuarded = allWorkspaces.Any(w => w.IsGuardAttached);
            SyncGlobalAgyHook(anyGuarded, ResolveGlobalAgyHooksPath(effectiveGlobalPath), _logger);
        }
    }

    internal static IReadOnlyList<string> SyncProjectHooksStatic(
        ProjectWorkspace workspace,
        ILogger? logger = null,
        string? deployDirOverride = null)
    {
        if (!workspace.IsGuardAttached ||
            string.IsNullOrWhiteSpace(workspace.Path) ||
            !Directory.Exists(workspace.Path))
        {
            return Array.Empty<string>();
        }

        var hookBridgeExe = DeployHookBridgeToLocalAppData(deployDirOverride, logger);
        var updatedFiles = new List<string>();

        var agyProjectPath = Path.Combine(workspace.Path, ".agents", "hooks.json");
        if (UpsertHookFile(
            agyProjectPath,
            root => EnsureAgyNamedHook(root, hookBridgeExe),
            logger))
        {
            updatedFiles.Add(agyProjectPath);
        }

        var geminiPath = Path.Combine(workspace.Path, ".gemini", "settings.json");
        if (UpsertHookFile(
            geminiPath,
            root =>
            {
                bool changed = EnsureNestedHookGroup(
                    root,
                    eventName: "BeforeAgent",
                    matcher: null,
                    BuildHookBridgeCommand(hookBridgeExe, "gemini", "BeforeAgent"),
                    createEntry: cmd => new JsonObject
                    {
                        ["name"] = "aegisx-preturn",
                        ["type"] = "command",
                        ["command"] = cmd,
                        ["timeout"] = 15
                    });

                if (EnsureNestedHookGroup(
                    root,
                    eventName: "BeforeTool",
                    matcher: ".*",
                    BuildHookBridgeCommand(hookBridgeExe, "gemini", "PreToolUse"),
                    createEntry: cmd => new JsonObject
                    {
                        ["name"] = "aegisx-guardrail",
                        ["type"] = "command",
                        ["command"] = cmd,
                        ["timeout"] = 15
                    }))
                {
                    changed = true;
                }

                return changed;
            },
            logger))
        {
            updatedFiles.Add(geminiPath);
        }

        var claudePath = Path.Combine(workspace.Path, ".claude", "settings.local.json");
        if (UpsertHookFile(
            claudePath,
            root =>
            {
                bool changed = EnsureNestedHookGroup(
                    root,
                    eventName: "UserPromptSubmit",
                    matcher: null,
                    BuildHookBridgeCommand(hookBridgeExe, "claude", "UserPromptSubmit"),
                    createEntry: cmd => new JsonObject
                    {
                        ["type"] = "command",
                        ["command"] = cmd,
                        ["timeout"] = 15
                    });

                if (EnsureNestedHookGroup(
                    root,
                    eventName: "PreToolUse",
                    matcher: ".*",
                    BuildHookBridgeCommand(hookBridgeExe, "claude", "PreToolUse"),
                    createEntry: cmd => new JsonObject
                    {
                        ["type"] = "command",
                        ["command"] = cmd,
                        ["timeout"] = 15
                    }))
                {
                    changed = true;
                }

                return changed;
            },
            logger))
        {
            updatedFiles.Add(claudePath);
        }

        var cursorPath = Path.Combine(workspace.Path, ".cursor", "hooks.json");
        if (UpsertHookFile(
            cursorPath,
            root =>
            {
                bool changed = false;
                if (root["version"] is null)
                {
                    root["version"] = 1;
                    changed = true;
                }

                var cmd = BuildHookBridgeCommand(hookBridgeExe, "cursor", "PreToolUse");
                foreach (var hookEvent in new[] { "beforeShellExecution", "beforeReadFile", "preToolUse" })
                {
                    if (EnsureFlatHookEntry(root, hookEvent, cmd, createEntry: c => new JsonObject { ["command"] = c }))
                    {
                        changed = true;
                    }
                }

                return changed;
            },
            logger))
        {
            updatedFiles.Add(cursorPath);
        }

        var windsurfPath = Path.Combine(workspace.Path, ".windsurf", "hooks.json");
        if (UpsertHookFile(
            windsurfPath,
            root =>
            {
                bool changed = false;
                var cmd = BuildHookBridgeCommand(hookBridgeExe, "windsurf", "PreToolUse");
                foreach (var hookEvent in new[] { "pre_read_code", "pre_write_code", "pre_run_command" })
                {
                    if (EnsureFlatHookEntry(root, hookEvent, cmd, createEntry: c => new JsonObject
                    {
                        ["command"] = c,
                        ["show_output"] = true
                    }))
                    {
                        changed = true;
                    }
                }

                return changed;
            },
            logger))
        {
            updatedFiles.Add(windsurfPath);
        }

        var copilotPath = Path.Combine(workspace.Path, ".github", "hooks", "aegisx.json");
        if (UpsertHookFile(
            copilotPath,
            root =>
            {
                bool changed = false;
                if (root["version"] is null)
                {
                    root["version"] = 1;
                    changed = true;
                }

                var cmd = BuildHookBridgeCommand(hookBridgeExe, "copilot", "PreToolUse");
                if (EnsureFlatHookEntry(root, "preToolUse", cmd, createEntry: c => new JsonObject
                {
                    ["type"] = "command",
                    ["command"] = c,
                    ["bash"] = c,
                    ["powershell"] = c,
                    ["timeoutSec"] = 15
                }))
                {
                    changed = true;
                }

                return changed;
            },
            logger))
        {
            updatedFiles.Add(copilotPath);
        }

        var codexPath = Path.Combine(workspace.Path, ".codex", "hooks.json");
        if (UpsertHookFile(
            codexPath,
            root => EnsureNestedHookGroup(
                root,
                eventName: "PreToolUse",
                matcher: string.Empty,
                BuildHookBridgeCommand(hookBridgeExe, "codex", "PreToolUse"),
                createEntry: cmd => new JsonObject
                {
                    ["type"] = "command",
                    ["command"] = cmd,
                    ["timeout"] = 15
                }),
            logger))
        {
            updatedFiles.Add(codexPath);
        }

        return updatedFiles;
    }

    internal static void RemoveProjectHooksStatic(ProjectWorkspace workspace, ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(workspace.Path) || !Directory.Exists(workspace.Path))
        {
            return;
        }

        RemoveAgyNamedHookFromFile(Path.Combine(workspace.Path, ".agents", "hooks.json"), logger);
        RemoveHooksFromFile(Path.Combine(workspace.Path, ".gemini", "settings.json"), isNestedGroupSchema: true, removeProvisionedVersionKey: false, logger);
        RemoveHooksFromFile(Path.Combine(workspace.Path, ".claude", "settings.local.json"), isNestedGroupSchema: true, removeProvisionedVersionKey: false, logger);
        RemoveHooksFromFile(Path.Combine(workspace.Path, ".cursor", "hooks.json"), isNestedGroupSchema: false, removeProvisionedVersionKey: true, logger);
        RemoveHooksFromFile(Path.Combine(workspace.Path, ".windsurf", "hooks.json"), isNestedGroupSchema: false, removeProvisionedVersionKey: false, logger);
        RemoveHooksFromFile(Path.Combine(workspace.Path, ".github", "hooks", "aegisx.json"), isNestedGroupSchema: false, removeProvisionedVersionKey: true, logger);
        RemoveHooksFromFile(Path.Combine(workspace.Path, ".codex", "hooks.json"), isNestedGroupSchema: true, removeProvisionedVersionKey: false, logger);
    }

    internal static bool SyncGlobalAgyHook(
        bool anyWorkspaceGuarded,
        string? globalHooksPath,
        ILogger? logger = null,
        string? deployDirOverride = null)
    {
        var targetPath = ResolveGlobalAgyHooksPath(globalHooksPath);
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        if (anyWorkspaceGuarded)
        {
            var hookBridgeExe = DeployHookBridgeToLocalAppData(deployDirOverride, logger);
            return UpsertHookFile(targetPath, root => EnsureAgyNamedHook(root, hookBridgeExe), logger);
        }

        return RemoveAgyNamedHookFromFile(targetPath, logger);
    }

    private static string ResolveGlobalAgyHooksPath(string? overridePath)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return Path.GetFullPath(overridePath.Trim());
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(userProfile, ".gemini", "config", "hooks.json");
    }

    private static string? _lastDeployedKey;

    internal static string DeployHookBridgeToLocalAppData(string? deployDirOverride = null, ILogger? logger = null)
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var targetDir = !string.IsNullOrWhiteSpace(deployDirOverride)
            ? Path.GetFullPath(deployDirOverride.Trim())
            : Path.Combine(localAppData, "AegisX", "bin");

        var targetExePath = Path.GetFullPath(Path.Combine(targetDir, "AegisX.HookBridge.exe"));
        var sourceExePath = ResolveHookBridgeSourceExecutable();

        if (!string.IsNullOrWhiteSpace(sourceExePath) && File.Exists(sourceExePath))
        {
            try
            {
                var sourceTicks = File.GetLastWriteTimeUtc(sourceExePath).Ticks;
                var cacheKey = $"{targetDir}|{sourceExePath}|{sourceTicks}";
                if (string.Equals(_lastDeployedKey, cacheKey, StringComparison.OrdinalIgnoreCase) &&
                    File.Exists(targetExePath) &&
                    File.GetLastWriteTimeUtc(targetExePath).Ticks >= sourceTicks)
                {
                    return targetExePath;
                }

                Directory.CreateDirectory(targetDir);
                var sourceDir = Path.GetDirectoryName(sourceExePath)!;
                foreach (var srcFile in Directory.EnumerateFiles(sourceDir))
                {
                    var ext = Path.GetExtension(srcFile);
                    if (!string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(ext, ".json", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var name = Path.GetFileName(srcFile);
                    var destFile = Path.Combine(targetDir, name);
                    CopyIfNewerSafe(srcFile, destFile);
                }

                var runtimesDir = Path.Combine(sourceDir, "runtimes");
                if (Directory.Exists(runtimesDir))
                {
                    foreach (var srcRuntimeFile in Directory.EnumerateFiles(runtimesDir, "*", SearchOption.AllDirectories))
                    {
                        var rel = Path.GetRelativePath(sourceDir, srcRuntimeFile);
                        CopyIfNewerSafe(srcRuntimeFile, Path.Combine(targetDir, rel));
                    }
                }

                if (File.Exists(targetExePath))
                {
                    _lastDeployedKey = cacheKey;
                }
            }
            catch (Exception ex)
            {
                logger?.LogDebug(ex, "Unable to deploy AegisX.HookBridge binary to '{TargetDir}'.", targetDir);
                return sourceExePath;
            }
        }

        return targetExePath;
    }

    private static void CopyIfNewerSafe(string sourceFile, string destFile)
    {
        try
        {
            var destDir = Path.GetDirectoryName(destFile);
            if (!string.IsNullOrWhiteSpace(destDir))
            {
                Directory.CreateDirectory(destDir);
            }

            var srcInfo = new FileInfo(sourceFile);
            if (!srcInfo.Exists)
            {
                return;
            }

            if (File.Exists(destFile))
            {
                var dstInfo = new FileInfo(destFile);
                if (dstInfo.Length == srcInfo.Length &&
                    dstInfo.LastWriteTimeUtc >= srcInfo.LastWriteTimeUtc)
                {
                    return;
                }
            }

            File.Copy(sourceFile, destFile, overwrite: true);
        }
        catch
        {
            // Non-fatal if locked by an active hook invocation; existing deployed copy stays usable.
        }
    }

    internal static string ResolveHookBridgeExecutableCommand() =>
        DeployHookBridgeToLocalAppData();

    private static string? ResolveHookBridgeSourceExecutable()
    {
        const string projectFolderName = "AegisX.HookBridge";
        const string exeFileName = "AegisX.HookBridge.exe";

        var direct = Path.Combine(AppContext.BaseDirectory, exeFileName);
        if (File.Exists(direct))
        {
            return Path.GetFullPath(direct);
        }

        try
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int depth = 0; depth < 8 && dir is not null; depth++, dir = dir.Parent)
            {
                var siblingRoot = Path.Combine(dir.FullName, projectFolderName);
                if (!Directory.Exists(siblingRoot))
                {
                    continue;
                }

                string[] binCandidates =
                [
                    Path.Combine(siblingRoot, "bin", "Debug", "net8.0-windows", exeFileName),
                    Path.Combine(siblingRoot, "bin", "Release", "net8.0-windows", exeFileName),
                    Path.Combine(siblingRoot, "bin", "x64", "Debug", "net8.0-windows", exeFileName),
                    Path.Combine(siblingRoot, "bin", "x64", "Release", "net8.0-windows", exeFileName),
                    Path.Combine(siblingRoot, "bin", "x64", "Debug", "net8.0-windows", "win-x64", exeFileName),
                    Path.Combine(siblingRoot, "bin", "ARM64", "Debug", "net8.0-windows", exeFileName),
                    Path.Combine(siblingRoot, "bin", "ARM64", "Release", "net8.0-windows", exeFileName)
                ];

                foreach (var candidate in binCandidates)
                {
                    if (File.Exists(candidate))
                    {
                        return Path.GetFullPath(candidate);
                    }
                }
            }
        }
        catch
        {
        }

        return null;
    }

    private static string BuildHookBridgeCommand(string hookBridgeExe, string client, string eventName)
    {
        var exeToken = hookBridgeExe.Contains(' ') ? $"\"{hookBridgeExe}\"" : hookBridgeExe;
        return $"{exeToken} --client {client} --event {eventName}";
    }

    private static bool EnsureAgyNamedHook(JsonObject root, string hookBridgeExe)
    {
        var preInvocationCmd = BuildHookBridgeCommand(hookBridgeExe, "agy", "PreInvocation");
        var preToolCmd = BuildHookBridgeCommand(hookBridgeExe, "agy", "PreToolUse");

        if (root["aegisx"] is JsonObject existingAegisx &&
            IsMatchingAgyFlatSection(existingAegisx["PreInvocation"], preInvocationCmd, expectedTimeout: 15) &&
            IsMatchingAgyGroupedSection(existingAegisx["PreToolUse"], expectedMatcher: "*", preToolCmd, expectedTimeout: 15))
        {
            return false;
        }

        root["aegisx"] = new JsonObject
        {
            ["PreInvocation"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "command",
                    ["command"] = preInvocationCmd,
                    ["timeout"] = 15
                }
            },
            ["PreToolUse"] = new JsonArray
            {
                new JsonObject
                {
                    ["matcher"] = "*",
                    ["hooks"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["type"] = "command",
                            ["command"] = preToolCmd,
                            ["timeout"] = 15
                        }
                    }
                }
            }
        };

        return true;
    }

    private static bool IsMatchingAgyFlatSection(
        JsonNode? sectionNode,
        string expectedCommand,
        int expectedTimeout)
    {
        if (sectionNode is not JsonArray arr || arr.Count != 1 || arr[0] is not JsonObject entry)
        {
            return false;
        }

        return string.Equals(entry["type"]?.GetValue<string>(), "command", StringComparison.Ordinal) &&
               string.Equals(entry["command"]?.GetValue<string>(), expectedCommand, StringComparison.Ordinal) &&
               entry["timeout"]?.GetValue<int>() == expectedTimeout;
    }

    private static bool IsMatchingAgyGroupedSection(
        JsonNode? sectionNode,
        string expectedMatcher,
        string expectedCommand,
        int expectedTimeout)
    {
        if (sectionNode is not JsonArray arr || arr.Count != 1 || arr[0] is not JsonObject groupObj)
        {
            return false;
        }

        var actualMatcher = groupObj["matcher"]?.GetValue<string>();
        if (!string.Equals(actualMatcher, expectedMatcher, StringComparison.Ordinal))
        {
            return false;
        }

        if (groupObj["hooks"] is not JsonArray hooksArr || hooksArr.Count != 1 || hooksArr[0] is not JsonObject entry)
        {
            return false;
        }

        return string.Equals(entry["command"]?.GetValue<string>(), expectedCommand, StringComparison.Ordinal) &&
               entry["timeout"]?.GetValue<int>() == expectedTimeout;
    }

    private static bool RemoveAgyNamedHookFromFile(string fullPath, ILogger? logger)
    {
        if (!File.Exists(fullPath))
        {
            return false;
        }

        try
        {
            var raw = File.ReadAllText(fullPath, Encoding.UTF8);
            if (JsonNode.Parse(raw) is not JsonObject root || !root.ContainsKey("aegisx"))
            {
                return false;
            }

            root.Remove("aegisx");
            bool wasProvisioned = root["_aegisxHookFileProvisioned"]?.GetValue<bool>() == true;
            if (wasProvisioned)
            {
                root.Remove("_aegisxHookFileProvisioned");
            }

            if (wasProvisioned && root.Count == 0)
            {
                ProjectFolderGuardWorker.SuppressInternalWritePath(fullPath);
                File.Delete(fullPath);
                return true;
            }

            WriteHookJsonAtomic(fullPath, root);
            return true;
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "Unable to remove AegisX named hook from '{ConfigPath}'.", fullPath);
            return false;
        }
    }

    private static bool UpsertHookFile(string fullPath, Func<JsonObject, bool> applyHookMutation, ILogger? logger)
    {
        try
        {
            bool existedBefore = File.Exists(fullPath);
            JsonObject root;
            if (existedBefore)
            {
                var raw = File.ReadAllText(fullPath, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(raw))
                {
                    root = new JsonObject();
                }
                else if (JsonNode.Parse(raw) is JsonObject parsed)
                {
                    root = parsed;
                }
                else
                {
                    logger?.LogWarning("Skipped injecting AegisX hook into non-object JSON file '{ConfigPath}'.", fullPath);
                    return false;
                }
            }
            else
            {
                root = new JsonObject { ["_aegisxHookFileProvisioned"] = true };
            }

            if (!applyHookMutation(root))
            {
                return false;
            }

            if (existedBefore)
            {
                var backupPath = $"{fullPath}.bak";
                if (!File.Exists(backupPath))
                {
                    File.Copy(fullPath, backupPath, overwrite: false);
                }
            }

            WriteHookJsonAtomic(fullPath, root);
            return true;
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Unable to inject AegisX hook config at '{ConfigPath}'.", fullPath);
            return false;
        }
    }

    private static void RemoveHooksFromFile(
        string fullPath,
        bool isNestedGroupSchema,
        bool removeProvisionedVersionKey,
        ILogger? logger)
    {
        if (!File.Exists(fullPath))
        {
            return;
        }

        try
        {
            var raw = File.ReadAllText(fullPath, Encoding.UTF8);
            if (JsonNode.Parse(raw) is not JsonObject root)
            {
                return;
            }

            bool modified = false;
            if (root["hooks"] is JsonObject hooksObj)
            {
                foreach (var eventKey in hooksObj.Select(k => k.Key).ToList())
                {
                    if (hooksObj[eventKey] is not JsonArray arr)
                    {
                        continue;
                    }

                    bool eventChanged = false;
                    for (int i = arr.Count - 1; i >= 0; i--)
                    {
                        if (isNestedGroupSchema)
                        {
                            if (arr[i] is JsonObject groupObj && groupObj["hooks"] is JsonArray innerArr)
                            {
                                for (int j = innerArr.Count - 1; j >= 0; j--)
                                {
                                    if (IsAegisHookEntry(innerArr[j]))
                                    {
                                        innerArr.RemoveAt(j);
                                        eventChanged = true;
                                    }
                                }

                                if (innerArr.Count == 0 && groupObj.Count <= 2 && groupObj.ContainsKey("hooks"))
                                {
                                    arr.RemoveAt(i);
                                    eventChanged = true;
                                }
                            }
                            else if (IsAegisHookEntry(arr[i]))
                            {
                                arr.RemoveAt(i);
                                eventChanged = true;
                            }
                        }
                        else if (IsAegisHookEntry(arr[i]))
                        {
                            arr.RemoveAt(i);
                            eventChanged = true;
                        }
                    }

                    if (eventChanged)
                    {
                        modified = true;
                        if (arr.Count == 0)
                        {
                            hooksObj.Remove(eventKey);
                        }
                    }
                }

                if (hooksObj.Count == 0 && modified)
                {
                    root.Remove("hooks");
                }
            }

            if (!modified)
            {
                return;
            }

            bool wasProvisioned = root["_aegisxHookFileProvisioned"]?.GetValue<bool>() == true;
            if (wasProvisioned)
            {
                root.Remove("_aegisxHookFileProvisioned");
                if (removeProvisionedVersionKey && root.Count == 1 && root.ContainsKey("version"))
                {
                    root.Remove("version");
                }
            }

            if (wasProvisioned && root.Count == 0)
            {
                ProjectFolderGuardWorker.SuppressInternalWritePath(fullPath);
                File.Delete(fullPath);
                logger?.LogInformation("Removed AegisX-provisioned hook file '{ConfigPath}'.", fullPath);
                return;
            }

            WriteHookJsonAtomic(fullPath, root);
            logger?.LogInformation("Removed AegisX hook entries from '{ConfigPath}'.", fullPath);
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "Unable to remove AegisX hooks from '{ConfigPath}'.", fullPath);
        }
    }

    private static bool EnsureNestedHookGroup(
        JsonObject root,
        string eventName,
        string? matcher,
        string expectedCommand,
        Func<string, JsonObject> createEntry)
    {
        if (root["hooks"] is not JsonObject hooksObj)
        {
            hooksObj = new JsonObject();
            root["hooks"] = hooksObj;
        }

        if (hooksObj[eventName] is not JsonArray eventArray)
        {
            eventArray = new JsonArray();
            hooksObj[eventName] = eventArray;
        }

        foreach (var groupNode in eventArray)
        {
            if (groupNode is JsonObject groupObj && groupObj["hooks"] is JsonArray innerHooks)
            {
                foreach (var entryNode in innerHooks)
                {
                    if (entryNode is JsonObject entryObj && IsAegisHookEntry(entryObj))
                    {
                        bool changed = false;
                        if (matcher is null)
                        {
                            if (groupObj.ContainsKey("matcher"))
                            {
                                groupObj.Remove("matcher");
                                changed = true;
                            }
                        }
                        else if (!string.Equals(groupObj["matcher"]?.GetValue<string>(), matcher, StringComparison.Ordinal))
                        {
                            groupObj["matcher"] = matcher;
                            changed = true;
                        }

                        var existingCmd = entryObj["command"]?.GetValue<string>();
                        if (!string.Equals(existingCmd, expectedCommand, StringComparison.Ordinal))
                        {
                            entryObj["command"] = expectedCommand;
                            changed = true;
                        }

                        return changed;
                    }
                }
            }
        }

        var group = new JsonObject();
        if (matcher is not null)
        {
            group["matcher"] = matcher;
        }
        group["hooks"] = new JsonArray { createEntry(expectedCommand) };
        eventArray.Add(group);
        return true;
    }

    private static bool EnsureFlatHookEntry(
        JsonObject root,
        string eventName,
        string expectedCommand,
        Func<string, JsonObject> createEntry)
    {
        if (root["hooks"] is not JsonObject hooksObj)
        {
            hooksObj = new JsonObject();
            root["hooks"] = hooksObj;
        }

        if (hooksObj[eventName] is not JsonArray eventArray)
        {
            eventArray = new JsonArray();
            hooksObj[eventName] = eventArray;
        }

        for (int i = 0; i < eventArray.Count; i++)
        {
            if (eventArray[i] is JsonObject entryObj && IsAegisHookEntry(entryObj))
            {
                var existingCmd = entryObj["command"]?.GetValue<string>();
                if (string.Equals(existingCmd, expectedCommand, StringComparison.Ordinal))
                {
                    return false;
                }

                eventArray[i] = createEntry(expectedCommand);
                return true;
            }
        }

        eventArray.Add(createEntry(expectedCommand));
        return true;
    }

    private static bool IsAegisHookEntry(JsonNode? node)
    {
        if (node is not JsonObject obj)
        {
            return false;
        }

        foreach (var key in new[] { "command", "bash", "powershell" })
        {
            var val = obj[key]?.GetValue<string>();
            if (!string.IsNullOrWhiteSpace(val) &&
                val.Contains("AegisX.HookBridge", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void WriteHookJsonAtomic(string targetPath, JsonNode node)
    {
        var dir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, PrettyHookWriterOptions))
        {
            node.WriteTo(writer);
        }

        var content = Encoding.UTF8.GetString(ms.ToArray());
        var tmp = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        ProjectFolderGuardWorker.SuppressInternalWritePath(targetPath);
        File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, targetPath, overwrite: true);
    }
}
