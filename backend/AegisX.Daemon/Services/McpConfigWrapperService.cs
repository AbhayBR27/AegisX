using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Services;

/// <summary>
/// Auto-provisions and wraps project MCP configs (.gemini/settings.json, .mcp.json,
/// .cursor/mcp.json, .claude/settings.json) with AegisX.McpProxy.exe + JobObjectHost,
/// always preserving a .bak backup before modifying any existing config file.
/// </summary>
public sealed class McpConfigWrapperService
{
    private static readonly JsonWriterOptions PrettyWriterOptions = new() { Indented = true };

    private static readonly string[] RelativeConfigCandidates =
    [
        Path.Combine(".gemini", "settings.json"),
        ".mcp.json",
        Path.Combine(".cursor", "mcp.json"),
        Path.Combine(".claude", "settings.json")
    ];

    private readonly AegisOptions _options;
    private readonly ILogger<McpConfigWrapperService> _logger;

    public McpConfigWrapperService(
        IOptions<AegisOptions> options,
        ILogger<McpConfigWrapperService> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public IReadOnlyList<string> WrapProjectConfigs(ProjectWorkspace workspace, AgentConfig? agent = null)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        if (string.IsNullOrWhiteSpace(workspace.Path) || !Directory.Exists(workspace.Path))
        {
            return Array.Empty<string>();
        }

        var effectiveAgentId = agent?.Id ?? $"runtime-{workspace.Id}";
        var pipeEndpoint = PipeEndpointHelper.ResolveEndpoint(
            _options.NamedPipe.Endpoint,
            _options.NamedPipe.ScopeEndpointByUserSid);
        var proxyExecutable = ResolveProxyExecutableCommand();
        var wrappedFiles = new List<string>();
        bool foundAnyExistingMcpConfig = false;

        foreach (var relative in RelativeConfigCandidates)
        {
            var fullPath = Path.Combine(workspace.Path, relative);
            if (!File.Exists(fullPath))
            {
                continue;
            }

            try
            {
                var rawJson = File.ReadAllText(fullPath);
                var node = JsonNode.Parse(rawJson) as JsonObject;
                if (node is null || node["mcpServers"] is not JsonObject serversObj || serversObj.Count == 0)
                {
                    continue;
                }

                foundAnyExistingMcpConfig = true;
                bool modified = WrapServersObject(serversObj, effectiveAgentId, workspace.Path, pipeEndpoint, proxyExecutable);
                if (modified)
                {
                    CreateBackupIfMissing(fullPath);
                    WriteAtomicUtf8(fullPath, SerializePrettyJson(node));
                    wrappedFiles.Add(fullPath);
                    _logger.LogInformation("Wrapped existing MCP config '{ConfigPath}' through AegisX.McpProxy.", fullPath);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Skipped wrapping malformed or inaccessible MCP config '{ConfigPath}'.", fullPath);
            }
        }

        if (!foundAnyExistingMcpConfig)
        {
            // Auto-provision default .mcp.json cleanly when no workspace MCP config exists yet.
            var defaultMcpJsonPath = Path.Combine(workspace.Path, ".mcp.json");
            try
            {
                var slug = new string(workspace.Name
                    .Select(ch => char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-')
                    .ToArray()).Trim('-');
                if (string.IsNullOrWhiteSpace(slug))
                {
                    slug = workspace.Id;
                }

                var serverKey = $"aegisx-guarded-{slug}";
                var rootObj = new JsonObject
                {
                    ["_aegisxProvisioned"] = true,
                    ["mcpServers"] = new JsonObject
                    {
                        [serverKey] = BuildProxyServerObject(
                            proxyExecutable,
                            effectiveAgentId,
                            pipeEndpoint,
                            workspace.Path,
                            "npx",
                            ["-y", "@modelcontextprotocol/server-filesystem", workspace.Path])
                    }
                };

                WriteAtomicUtf8(defaultMcpJsonPath, SerializePrettyJson(rootObj));
                wrappedFiles.Add(defaultMcpJsonPath);
                _logger.LogInformation("Auto-provisioned guarded '.mcp.json' at '{ConfigPath}'.", defaultMcpJsonPath);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Unable to auto-provision '.mcp.json' at '{WorkspacePath}'.", workspace.Path);
            }
        }

        bool attachedMcpConfigsChanged = wrappedFiles.Count > 0;

        if (attachedMcpConfigsChanged || workspace.IsGuardAttached)
        {
            var hookFiles = SyncWorkspaceHooks(workspace);
            foreach (var hookFile in hookFiles)
            {
                if (!wrappedFiles.Contains(hookFile, StringComparer.OrdinalIgnoreCase))
                {
                    wrappedFiles.Add(hookFile);
                }
            }
        }

        return wrappedFiles;
    }

    public IReadOnlyList<string> SyncWorkspaceHooks(ProjectWorkspace workspace) =>
        WorkspaceClassFolderSyncService.SyncProjectHooksStatic(workspace, _logger);

    public void RemoveWorkspaceHooks(ProjectWorkspace workspace) =>
        WorkspaceClassFolderSyncService.RemoveProjectHooksStatic(workspace, _logger);

    public void UnwrapOrRestoreProjectConfigs(ProjectWorkspace workspace)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        if (string.IsNullOrWhiteSpace(workspace.Path) || !Directory.Exists(workspace.Path))
        {
            return;
        }

        foreach (var relative in RelativeConfigCandidates)
        {
            var fullPath = Path.Combine(workspace.Path, relative);
            var backupPath = $"{fullPath}.bak";

            try
            {
                if (File.Exists(backupPath))
                {
                    AegisX.Daemon.Workers.ProjectFolderGuardWorker.SuppressInternalWritePath(fullPath);
                    File.Move(backupPath, fullPath, overwrite: true);
                    _logger.LogInformation("Restored MCP config backup '{BackupPath}' -> '{ConfigPath}'.", backupPath, fullPath);
                    continue;
                }

                if (File.Exists(fullPath))
                {
                    var node = JsonNode.Parse(File.ReadAllText(fullPath)) as JsonObject;
                    if (node?["_aegisxProvisioned"]?.GetValue<bool>() == true)
                    {
                        File.Delete(fullPath);
                        _logger.LogInformation("Removed auto-provisioned '.mcp.json' at '{ConfigPath}'.", fullPath);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Unable to restore/unwrap MCP config '{ConfigPath}'.", fullPath);
            }
        }

        RemoveWorkspaceHooks(workspace);
    }

    private static bool WrapServersObject(
        JsonObject serversObj,
        string agentId,
        string workspacePath,
        string pipeEndpoint,
        string proxyExecutable)
    {
        bool anyModified = false;

        foreach (var kvp in serversObj.ToList())
        {
            if (kvp.Value is not JsonObject entry)
            {
                continue;
            }

            var currentCmd = entry["command"]?.GetValue<string>()?.Trim();
            if (string.IsNullOrWhiteSpace(currentCmd) ||
                currentCmd.Contains("AegisX.McpProxy", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var origArgs = new List<string>();
            if (entry["args"] is JsonArray argsArray)
            {
                foreach (var argNode in argsArray)
                {
                    var val = argNode?.GetValue<string>();
                    if (val is not null)
                    {
                        origArgs.Add(val);
                    }
                }
            }

            serversObj[kvp.Key] = BuildProxyServerObject(
                proxyExecutable,
                agentId,
                pipeEndpoint,
                workspacePath,
                currentCmd,
                origArgs);
            anyModified = true;
        }

        return anyModified;
    }

    private static JsonObject BuildProxyServerObject(
        string proxyCommand,
        string agentId,
        string pipeEndpoint,
        string workspacePath,
        string targetCommand,
        IReadOnlyList<string> targetArgs)
    {
        var args = new JsonArray
        {
            "--agent",
            agentId,
            "--pipe",
            pipeEndpoint,
            "--workspace",
            workspacePath,
            "--target",
            targetCommand,
            "--"
        };

        foreach (var a in targetArgs)
        {
            args.Add(a);
        }

        return new JsonObject
        {
            ["command"] = proxyCommand,
            ["args"] = args
        };
    }

    private static string ResolveProxyExecutableCommand() =>
        ResolveCompanionExecutableCommand("AegisX.McpProxy", "AegisX.McpProxy.exe");

    private static string ResolveCompanionExecutableCommand(string projectFolderName, string exeFileName)
    {
        var direct = Path.Combine(AppContext.BaseDirectory, exeFileName);
        if (File.Exists(direct))
        {
            return direct;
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

        return exeFileName;
    }

    private static void CreateBackupIfMissing(string filePath)
    {
        var backupPath = $"{filePath}.bak";
        if (!File.Exists(backupPath))
        {
            File.Copy(filePath, backupPath, overwrite: false);
        }
    }

    private static string SerializePrettyJson(JsonNode node)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, PrettyWriterOptions))
        {
            node.WriteTo(writer);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteAtomicUtf8(string targetPath, string content)
    {
        var dir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        AegisX.Daemon.Workers.ProjectFolderGuardWorker.SuppressInternalWritePath(targetPath);
        File.WriteAllText(tmp, content, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, targetPath, overwrite: true);
    }
}
