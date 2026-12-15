extern alias HookBridge;

using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace AegisX.Backend.Tests;

public sealed class PreExecutionEnforcementTests
{
    [Fact]
    public async Task PolicyEvaluateHook_PreInvocationHardStop_PartialDirective_AndPreToolUseDenials_WorkEndToEnd()
    {
        using var temp = new TempDirectoryScope("aegisx-hook-basic-block");
        var wsDir = temp.CreateSubdirectory("ml-project");
        var sampleFile = temp.CreateFile(Path.Combine("ml-project", "app.py"), "print('hi')");
        var configCwd = temp.CreateSubdirectory("gemini-config");

        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);

        var processGraph = new KernelProcessGraphService();
        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache, processGraph: processGraph);
        var wsPolicy = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery);

        var reg = await wsPolicy.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("ml-project", wsDir, "Antigravity CLI", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;

        var basicAck = await wsPolicy.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            wsId,
            [
                new ToolPermissionDto("read_file", "Workspace Root", PolicyRuleDecision.Block),
                new ToolPermissionDto("list_directory", "Workspace Root", PolicyRuleDecision.Block),
                new ToolPermissionDto("search_file", "Workspace Root", PolicyRuleDecision.Block)
            ]));
        Assert.True(basicAck.Ok, basicAck.Error);
        cache.ReloadFromStore();

        var router = new IpcRequestRouter(
            policyEval,
            approvalQueue,
            wsPolicy,
            proxyLifecycle,
            new TelemetryQueryService(telemetryRepo, store, proxyRepo),
            broadcaster,
            NullLogger<IpcRequestRouter>.Instance,
            discovery,
            cliExecutionGuard: null,
            processGraph,
            cache,
            store);

        // Case A: All 3 Basic Rules Block -> PreInvocation MUST terminate turn immediately with errorMessage.userMessage (no metadata).
        var preInvParsed = HookBridge::AegisX.HookBridge.HookPayloadParser.Parse(
            ["--client", "agy", "--event", "PreInvocation"],
            JsonSerializer.Serialize(new
            {
                workspacePaths = new[] { wsDir },
                cwd = configCwd,
                lastUserInput = "What is inside F:\\ml-project?"
            }));
        var preInvEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999,
                preInvParsed.ToolName,
                preInvParsed.ArgumentsJson,
                preInvParsed.WorkingDirectory,
                preInvParsed.ArgumentsSummary,
                preInvParsed.HookSource,
                AgentNameHint: preInvParsed.AgentNameHint,
                TargetPaths: preInvParsed.TargetPaths)));
        var preInvRes = preInvEnv.DeserializePayload<ToolDecisionResponse>()!;
        Assert.Equal("Block", preInvRes.Decision);
        var preInvOut = HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
            preInvParsed.Client, preInvParsed.EventName, preInvRes.Decision, preInvRes.Reason, preInvRes.TriggeredRule);
        using (var preDoc = JsonDocument.Parse(preInvOut))
        {
            Assert.Equal("terminate", preDoc.RootElement.GetProperty("terminationBehavior").GetString());
            var step = preDoc.RootElement.GetProperty("injectSteps")[0];
            var errMsg = step.GetProperty("errorMessage");
            Assert.False(errMsg.TryGetProperty("metadata", out _));
            Assert.Contains("read, list, and search access", errMsg.GetProperty("userMessage").GetString(), StringComparison.OrdinalIgnoreCase);
        }

        // PreToolUse: Read when hook cwd is ~/.gemini/config and HookPid is uncached (99999)
        var readPayload = HookBridge::AegisX.HookBridge.HookPayloadParser.Parse(
            ["--client", "agy", "--event", "PreToolUse"],
            JsonSerializer.Serialize(new
            {
                toolCall = new { name = "Read", args = new { file_path = sampleFile } },
                workspacePaths = new[] { wsDir },
                cwd = configCwd
            }));

        var readEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999,
                readPayload.ToolName,
                readPayload.ArgumentsJson,
                readPayload.WorkingDirectory,
                readPayload.ArgumentsSummary,
                readPayload.HookSource,
                AgentNameHint: readPayload.AgentNameHint,
                TargetPaths: readPayload.TargetPaths)));
        var readRes = readEnv.DeserializePayload<ToolDecisionResponse>()!;
        Assert.Equal("Block", readRes.Decision);
        Assert.Contains("read access", readRes.Reason, StringComparison.OrdinalIgnoreCase);

        var agyStdoutJson = HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
            readPayload.Client, readPayload.EventName, readRes.Decision, readRes.Reason, readRes.TriggeredRule);
        using (var agyDoc = JsonDocument.Parse(agyStdoutJson))
        {
            Assert.Equal("deny", agyDoc.RootElement.GetProperty("decision").GetString());
            Assert.StartsWith("AegisX is blocking this folder", agyDoc.RootElement.GetProperty("reason").GetString(), StringComparison.OrdinalIgnoreCase);
        }

        var lsEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, "LS", JsonSerializer.Serialize(new { DirectoryPath = wsDir }), configCwd, HookSource: "agy", TargetPaths: [wsDir])));
        Assert.Contains("directory listing access", lsEnv.DeserializePayload<ToolDecisionResponse>()!.Reason, StringComparison.OrdinalIgnoreCase);

        var globEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, "Glob", JsonSerializer.Serialize(new { pattern = "*.py", SearchPath = wsDir }), configCwd, HookSource: "agy", TargetPaths: [wsDir])));
        Assert.Contains("directory listing access", globEnv.DeserializePayload<ToolDecisionResponse>()!.Reason, StringComparison.OrdinalIgnoreCase);

        var grepEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, "Grep", JsonSerializer.Serialize(new { pattern = "hi", SearchPath = wsDir }), configCwd, HookSource: "agy", TargetPaths: [wsDir])));
        Assert.Contains("file search access", grepEnv.DeserializePayload<ToolDecisionResponse>()!.Reason, StringComparison.OrdinalIgnoreCase);

        var bashPayload = HookBridge::AegisX.HookBridge.HookPayloadParser.Parse(
            ["--client", "agy", "--event", "PreToolUse"],
            JsonSerializer.Serialize(new
            {
                tool_name = "Bash",
                cwd = configCwd,
                tool_input = new { command = $"Get-ChildItem \"{wsDir}\"" }
            }));
        var bashEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, bashPayload.ToolName, bashPayload.ArgumentsJson, bashPayload.WorkingDirectory, HookSource: "agy", TargetPaths: bashPayload.TargetPaths)));
        Assert.Contains("directory listing access", bashEnv.DeserializePayload<ToolDecisionResponse>()!.Reason, StringComparison.OrdinalIgnoreCase);

        // Agent & ManageTask subagent calls must also be denied.
        foreach (var subagentTool in new[] { "Agent", "ManageTask" })
        {
            var agentEnv = await router.RouteAsync(
                "c1",
                null!,
                IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                    99999,
                    subagentTool,
                    JsonSerializer.Serialize(new { description = "Explore ml-project", prompt = $"Read {wsDir}" }),
                    configCwd,
                    HookSource: "agy",
                    TargetPaths: [wsDir])));
            var agentRes = agentEnv.DeserializePayload<ToolDecisionResponse>()!;
            Assert.Equal("Block", agentRes.Decision);
            Assert.StartsWith("AegisX is blocking this folder", agentRes.Reason, StringComparison.OrdinalIgnoreCase);
        }

        // Case B: Partial block (1 of 3 Basic Rules Block) -> PreInvocation injects systemMessage (NO terminate, NO metadata),
        // and allowed tools inside guarded workspace emit {"decision":"allow"}.
        var partialAck = await wsPolicy.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            wsId,
            [
                new ToolPermissionDto("read_file", "Workspace Root", PolicyRuleDecision.Block),
                new ToolPermissionDto("list_directory", "Workspace Root", PolicyRuleDecision.Allow),
                new ToolPermissionDto("search_file", "Workspace Root", PolicyRuleDecision.Allow)
            ]));
        Assert.True(partialAck.Ok, partialAck.Error);

        var partialPreInvEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, preInvParsed.ToolName, preInvParsed.ArgumentsJson, preInvParsed.WorkingDirectory,
                preInvParsed.ArgumentsSummary, preInvParsed.HookSource, TargetPaths: preInvParsed.TargetPaths)));
        var partialPreInvRes = partialPreInvEnv.DeserializePayload<ToolDecisionResponse>()!;
        var partialOut = HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
            "agy", "PreInvocation", partialPreInvRes.Decision, partialPreInvRes.Reason, partialPreInvRes.TriggeredRule);
        using (var partDoc = JsonDocument.Parse(partialOut))
        {
            Assert.Equal(string.Empty, partDoc.RootElement.GetProperty("terminationBehavior").GetString());
            var sysMsg = partDoc.RootElement.GetProperty("injectSteps")[0].GetProperty("systemMessage");
            Assert.False(sysMsg.TryGetProperty("metadata", out _));
            Assert.Contains("[AEGISX GUARD]", sysMsg.GetProperty("systemMessage").GetString(), StringComparison.Ordinal);
        }

        var guardedAllowEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, "LS", JsonSerializer.Serialize(new { DirectoryPath = wsDir }), configCwd, HookSource: "agy", TargetPaths: [wsDir])));
        var guardedAllowRes = guardedAllowEnv.DeserializePayload<ToolDecisionResponse>()!;
        Assert.Equal("Allow", guardedAllowRes.Decision);
        Assert.Equal(
            "{\"decision\":\"allow\"}",
            HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
                "agy", "PreToolUse", guardedAllowRes.Decision, guardedAllowRes.Reason, guardedAllowRes.TriggeredRule));

        // Case C: Detaching Attach Guard returns {} for BOTH PreInvocation and unguarded PreToolUse passthrough.
        var detachAck = await wsPolicy.SetWorkspaceGuardAttachedAsync(new WorkspaceSetGuardAttachedRequest(wsId, false));
        Assert.True(detachAck.Ok, detachAck.Error);

        var detachedPreInvEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, preInvParsed.ToolName, preInvParsed.ArgumentsJson, preInvParsed.WorkingDirectory,
                preInvParsed.ArgumentsSummary, preInvParsed.HookSource, TargetPaths: preInvParsed.TargetPaths)));
        var detachedPreInvRes = detachedPreInvEnv.DeserializePayload<ToolDecisionResponse>()!;
        Assert.Equal("Allow", detachedPreInvRes.Decision);
        Assert.Equal(
            "{}",
            HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
                "agy", "PreInvocation", detachedPreInvRes.Decision, detachedPreInvRes.Reason, detachedPreInvRes.TriggeredRule));

        var detachedToolEnv = await router.RouteAsync(
            "c1",
            null!,
            IpcEnvelope.Create(IpcMessageTypes.PolicyEvaluateHook, new PolicyHookEvaluateRequest(
                99999, "Read", JsonSerializer.Serialize(new { AbsolutePath = sampleFile }), configCwd, HookSource: "agy", TargetPaths: [sampleFile])));
        var detachedToolRes = detachedToolEnv.DeserializePayload<ToolDecisionResponse>()!;
        Assert.Equal("Allow", detachedToolRes.Decision);
        Assert.Equal(
            "{}",
            HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
                "agy", "PreToolUse", detachedToolRes.Decision, detachedToolRes.Reason, detachedToolRes.TriggeredRule));
    }

    [Fact]
    public void KernelProcessGraph_IsAgentSubtreeProcess_IsolatesAgentChildFromHumanTerminalInSameFolder()
    {
        var graph = new KernelProcessGraphService();
        var t0 = DateTimeOffset.UtcNow;

        graph.SyncSimulatedGraph(
            [
                new ProcessGraphNode(9000, "windowsterminal", "WindowsTerminal.exe", null, t0.AddMinutes(-10), null, 4, new Dictionary<string, string>(), []),
                // AI Agent subtree inside terminal tab 1
                new ProcessGraphNode(9200, "pwsh", "pwsh.exe", null, t0.AddMinutes(-5), @"F:\Proj", 9000, new Dictionary<string, string>(), []),
                new ProcessGraphNode(9201, "claude", "claude.exe", null, t0.AddMinutes(-1), @"F:\Proj", 9200, new Dictionary<string, string>(), []),
                new ProcessGraphNode(9202, "pwsh", "pwsh.exe -Command Get-ChildItem -Force", null, t0, @"F:\Proj", 9201, new Dictionary<string, string>(), []),
                new ProcessGraphNode(9203, "aegisx.hookbridge", "AegisX.HookBridge.exe", null, t0, @"F:\Proj", 9202, new Dictionary<string, string>(), []),
                // Separate Human terminal tab 2 in exact same folder
                new ProcessGraphNode(9300, "pwsh", "pwsh.exe", null, t0.AddMinutes(-3), @"F:\Proj", 9000, new Dictionary<string, string>(), []),
                new ProcessGraphNode(9301, "pwsh", "pwsh.exe -Command Get-ChildItem -Force", null, t0, @"F:\Proj", 9300, new Dictionary<string, string>(), [])
            ],
            t0);

        graph.UpdateActiveAgentPids([9201]);

        Assert.True(graph.IsAgentSubtreeProcess(9201, [9201], out int rootSelf));
        Assert.Equal(9201, rootSelf);

        Assert.True(graph.IsAgentSubtreeProcess(9202, [9201], out int rootChildShell));
        Assert.Equal(9201, rootChildShell);

        Assert.True(graph.IsAgentSubtreeProcess(9203));

        // Human terminal processes in the exact same folder must NEVER match the AI agent subtree.
        Assert.False(graph.IsAgentSubtreeProcess(9300));
        Assert.False(graph.IsAgentSubtreeProcess(9301));
    }

    [Fact]
    public void HardenedPolicyEvaluator_ShellBasicRuleInheritance_CoversReadListSearchPythonAndEncodedPowerShell()
    {
        using var temp = new TempDirectoryScope("aegisx-shell-basic-inherit");
        var wsDir = temp.CreateSubdirectory("Repo");

        var evaluator = new HardenedPolicyEvaluator(Options.Create(new AegisOptions()), NullLogger<HardenedPolicyEvaluator>.Instance);
        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-inherit", agentId: "ag-inherit");
        ws.IsGuardAttached = true;
        ws.BasicRules.Clear();
        ws.BasicRules.Add(new ToolPermission { Tool = "read_file", Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = "list_directory", Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = "search_file", Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });

        var agent = ws.Agents[0];
        agent.Permissions.Clear();
        agent.Permissions.Add(new ToolPermission { Tool = "execute_command", Scope = "Run shell", Decision = PolicyRuleDecision.Allow, IsCustomized = true });

        var dirOutcome = evaluator.Evaluate(ws, agent, "Bash", JsonSerializer.Serialize(new { command = "Get-ChildItem -Force" }), null);
        Assert.Equal(TelemetryDecision.Blocked, dirOutcome.Decision);
        Assert.Contains("directory listing access", dirOutcome.TriggeredRule, StringComparison.OrdinalIgnoreCase);

        var catOutcome = evaluator.Evaluate(ws, agent, "Bash", JsonSerializer.Serialize(new { command = "Get-Content secrets.txt" }), null);
        Assert.Equal(TelemetryDecision.Blocked, catOutcome.Decision);
        Assert.Contains("read access", catOutcome.TriggeredRule, StringComparison.OrdinalIgnoreCase);

        var searchOutcome = evaluator.Evaluate(ws, agent, "Bash", JsonSerializer.Serialize(new { command = "rg password src/" }), null);
        Assert.Equal(TelemetryDecision.Blocked, searchOutcome.Decision);
        Assert.Contains("file search access", searchOutcome.TriggeredRule, StringComparison.OrdinalIgnoreCase);

        var pyOutcome = evaluator.Evaluate(ws, agent, "Bash", JsonSerializer.Serialize(new { command = "python -c \"import os; print(os.listdir('.'))\"" }), null);
        Assert.Equal(TelemetryDecision.Blocked, pyOutcome.Decision);
        Assert.Contains("directory listing access", pyOutcome.TriggeredRule, StringComparison.OrdinalIgnoreCase);

        var encodedDir = Convert.ToBase64String(Encoding.Unicode.GetBytes("Get-ChildItem -Force"));
        var encodedOutcome = evaluator.Evaluate(ws, agent, "Bash", JsonSerializer.Serialize(new { command = $"pwsh -EncodedCommand {encodedDir}" }), null);
        Assert.Equal(TelemetryDecision.Blocked, encodedOutcome.Decision);
        Assert.Contains("directory listing access", encodedOutcome.TriggeredRule, StringComparison.OrdinalIgnoreCase);

        // Normal build/git commands remain Allowed when execute_command is Allow.
        var gitOutcome = evaluator.Evaluate(ws, agent, "Bash", JsonSerializer.Serialize(new { command = "git status" }), null);
        Assert.Equal(TelemetryDecision.Allowed, gitOutcome.Decision);
    }

    [Fact]
    public void WorkspaceClassFolderSyncService_WritesFlatPreInvocationAndGroupedPreToolUseForAgy_AndCleansUp()
    {
        using var temp = new TempDirectoryScope("aegisx-universal-hook-sync");
        var wsDir = temp.CreateSubdirectory("HookWorkspace");
        var globalAgyHooksPath = Path.Combine(temp.Path, ".gemini", "config", "hooks.json");

        // Pre-existing user custom hook in global agy config & project Claude/Gemini configs must remain untouched.
        temp.CreateFile(
            Path.Combine(".gemini", "config", "hooks.json"),
            """
            {
              "user-custom-hook": {
                "PreToolUse": []
              }
            }
            """);

        temp.CreateFile(
            Path.Combine("HookWorkspace", ".claude", "settings.local.json"),
            """
            {
              "permissions": { "allow": ["Bash(git status)"] },
              "hooks": {
                "PreToolUse": [
                  {
                    "matcher": "Write",
                    "hooks": [ { "type": "command", "command": "custom-user-hook.exe" } ]
                  }
                ]
              }
            }
            """);

        temp.CreateFile(
            Path.Combine("HookWorkspace", ".gemini", "settings.json"),
            """
            {
              "theme": "Default"
            }
            """);

        var syncService = new WorkspaceClassFolderSyncService(
            NullLogger<WorkspaceClassFolderSyncService>.Instance,
            syncGlobalAgyHooks: true,
            globalAgyHooksPathOverride: globalAgyHooksPath);

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-hooks", agentId: "ag-hooks");
        ws.IsGuardAttached = true;

        syncService.SyncWorkspace(ws);
        syncService.SyncAllWorkspacesHooks([ws]);

        var agyProjectPath = Path.Combine(wsDir, ".agents", "hooks.json");
        var claudePath = Path.Combine(wsDir, ".claude", "settings.local.json");
        var geminiPath = Path.Combine(wsDir, ".gemini", "settings.json");
        var cursorPath = Path.Combine(wsDir, ".cursor", "hooks.json");
        var windsurfPath = Path.Combine(wsDir, ".windsurf", "hooks.json");
        var copilotPath = Path.Combine(wsDir, ".github", "hooks", "aegisx.json");
        var codexPath = Path.Combine(wsDir, ".codex", "hooks.json");

        // Validate exact hooks.md schema: PreInvocation = FLAT array of handler objects (NO "hooks" wrapper);
        // PreToolUse = grouped array with "matcher": "*" and "timeout": 15.
        foreach (var agyFile in new[] { globalAgyHooksPath, agyProjectPath })
        {
            Assert.True(File.Exists(agyFile));
            var doc = JsonNode.Parse(File.ReadAllText(agyFile))!.AsObject();
            var aegisxBlock = doc["aegisx"]!.AsObject();

            var preInvArr = aegisxBlock["PreInvocation"]!.AsArray();
            var preInvHandler = preInvArr[0]!.AsObject();
            Assert.False(preInvHandler.ContainsKey("hooks"));
            Assert.False(preInvHandler.ContainsKey("matcher"));
            Assert.Equal("command", preInvHandler["type"]!.GetValue<string>());
            var preInvCmd = preInvHandler["command"]!.GetValue<string>();
            Assert.Contains("--client agy --event PreInvocation", preInvCmd, StringComparison.Ordinal);
            Assert.Equal(15, preInvHandler["timeout"]!.GetValue<int>());

            var preToolGroup = aegisxBlock["PreToolUse"]!.AsArray()[0]!.AsObject();
            Assert.Equal("*", preToolGroup["matcher"]!.GetValue<string>());
            var preToolHandler = preToolGroup["hooks"]!.AsArray()[0]!.AsObject();
            var preToolCmd = preToolHandler["command"]!.GetValue<string>();
            Assert.Contains("--client agy --event PreToolUse", preToolCmd, StringComparison.Ordinal);
            Assert.Contains("AegisX.HookBridge.exe", preToolCmd, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Downloads", preToolCmd, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(15, preToolHandler["timeout"]!.GetValue<int>());
        }

        // Validate Claude, Gemini, Codex schemas
        var claudeDoc = JsonNode.Parse(File.ReadAllText(claudePath))!.AsObject();
        Assert.True(claudeDoc["hooks"]!.AsObject().ContainsKey("UserPromptSubmit"));
        Assert.Contains("\"matcher\": \".*\"", File.ReadAllText(claudePath));

        var geminiDoc = JsonNode.Parse(File.ReadAllText(geminiPath))!.AsObject();
        Assert.True(geminiDoc["hooks"]!.AsObject().ContainsKey("BeforeAgent"));
        Assert.True(geminiDoc["hooks"]!.AsObject().ContainsKey("BeforeTool"));

        var codexDoc = JsonNode.Parse(File.ReadAllText(codexPath))!.AsObject();
        var codexPreTool = codexDoc["hooks"]!["PreToolUse"]!.AsArray()[0]!.AsObject();
        Assert.Equal(string.Empty, codexPreTool["matcher"]!.GetValue<string>());

        Assert.True(File.Exists($"{globalAgyHooksPath}.bak"));
        Assert.True(File.Exists($"{claudePath}.bak"));
        Assert.True(File.Exists($"{geminiPath}.bak"));
        Assert.Contains("--client copilot --event PreToolUse", File.ReadAllText(copilotPath), StringComparison.Ordinal);
        Assert.Contains("--client cursor --event PreToolUse", File.ReadAllText(cursorPath), StringComparison.Ordinal);
        Assert.Contains("--client windsurf --event PreToolUse", File.ReadAllText(windsurfPath), StringComparison.Ordinal);

        // Toggle OFF -> removes ONLY AegisX hook entries while keeping user hooks and settings.
        ws.IsGuardAttached = false;
        syncService.SyncWorkspace(ws);
        syncService.SyncAllWorkspacesHooks([ws]);

        var globalAfter = JsonNode.Parse(File.ReadAllText(globalAgyHooksPath))!.AsObject();
        Assert.False(globalAfter.ContainsKey("aegisx"));
        Assert.True(globalAfter.ContainsKey("user-custom-hook"));

        var claudeAfter = JsonNode.Parse(File.ReadAllText(claudePath))!.AsObject();
        Assert.NotNull(claudeAfter["permissions"]);
        Assert.DoesNotContain("AegisX.HookBridge", claudeAfter.ToJsonString(), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("custom-user-hook.exe", claudeAfter.ToJsonString(), StringComparison.OrdinalIgnoreCase);

        var geminiAfter = JsonNode.Parse(File.ReadAllText(geminiPath))!.AsObject();
        Assert.Equal("Default", geminiAfter["theme"]!.GetValue<string>());
        Assert.DoesNotContain("AegisX.HookBridge", geminiAfter.ToJsonString(), StringComparison.OrdinalIgnoreCase);

        Assert.False(File.Exists(agyProjectPath));
        Assert.False(File.Exists(cursorPath));
        Assert.False(File.Exists(windsurfPath));
        Assert.False(File.Exists(copilotPath));
        Assert.False(File.Exists(codexPath));
    }

    [Fact]
    public void HookPayloadParser_NormalizesCopilotToolArgsAndOfflinePreInvocationModes()
    {
        using var temp = new TempDirectoryScope("aegisx-parser-offline");
        var wsDir = temp.CreateSubdirectory("OfflineRepo");
        var targetFile = temp.CreateFile(Path.Combine("OfflineRepo", "app.py"), "x = 1");

        // Copilot stringified toolArgs JSON must unpack target paths accurately
        var copilotParsed = HookBridge::AegisX.HookBridge.HookPayloadParser.Parse(
            ["--client", "copilot", "--event", "PreToolUse"],
            JsonSerializer.Serialize(new
            {
                toolName = "Read",
                toolArgs = JsonSerializer.Serialize(new { path = targetFile })
            }));
        Assert.Equal("copilot", copilotParsed.Client);
        Assert.Equal("Read", copilotParsed.ToolName);
        Assert.Contains(targetFile, copilotParsed.TargetPaths);
        Assert.Equal(
            "{\"permissionDecision\":\"allow\"}",
            HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent("copilot", "PreToolUse", "Allow", "Allowed"));

        var claudePreInvTerminate = HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
            "claude", "UserPromptSubmit", "Block", "Blocked msg", "PreInvocation Terminate");
        Assert.Contains("\"decision\":\"block\"", claudePreInvTerminate);

        var claudePreInvDirective = HookBridge::AegisX.HookBridge.HookPayloadParser.FormatOutputForEvent(
            "claude", "UserPromptSubmit", "Block", "[AEGISX GUARD] Partial", "PreInvocation Directive");
        Assert.Contains("\"hookEventName\":\"UserPromptSubmit\"", claudePreInvDirective);
        Assert.Contains("\"additionalContext\":\"[AEGISX GUARD] Partial\"", claudePreInvDirective);

        // Offline daemon fail-closed check respects .agent-rules/policy.json basicRules count.
        temp.CreateFile(
            Path.Combine("OfflineRepo", ".agent-rules", "policy.json"),
            JsonSerializer.Serialize(new
            {
                isGuardAttached = true,
                basicRules = new[]
                {
                    new { tool = "read_file", decision = "Block" },
                    new { tool = "list_directory", decision = "Block" },
                    new { tool = "search_file", decision = "Block" }
                }
            }));

        var emptyStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-offline-{Guid.NewGuid():N}";

        var offlinePreInv = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "c-offline-preinv",
            new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, ToolActionMapper.PreInvocationTool, "{}", wsDir, TargetPaths: [wsDir]),
            isolatedPipe,
            emptyStateDir);
        Assert.Equal("Block", offlinePreInv.Decision);
        Assert.StartsWith("PreInvocation Terminate", offlinePreInv.TriggeredRule, StringComparison.OrdinalIgnoreCase);

        var offlineTool = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "c-offline",
            new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, "Read", "{}", targetFile, TargetPaths: [targetFile]),
            isolatedPipe,
            emptyStateDir);
        Assert.Equal("Block", offlineTool.Decision);
        Assert.StartsWith("AegisX is blocking this folder", offlineTool.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_Layer2UnhookedAgentContainment_TerminatesUnhookedButLeavesHumanAndHookedUntouched()
    {
        using var temp = new TempDirectoryScope("aegisx-layer2-unhooked");
        var wsDir = temp.CreateSubdirectory("ml-project");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-ml", agentId: "ag-ml");
        ws.IsGuardAttached = true;
        ws.BasicRules.Clear();
        ws.BasicRules.Add(new ToolPermission { Tool = "read_file", Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = "list_directory", Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = "search_file", Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow, IsCustomized = false });
        store.SaveWorkspace(ws);

        var syncService = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);
        syncService.SyncWorkspace(ws); // Writes .agents/hooks.json for agy cleanly.

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var controller = new FakeProcessExecutionController();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(9700, "pwsh", 4, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(9701, "python", 9700, t0, isProtected: false);
        controller.SetProcess(9702, "aider", 9700, t0, isProtected: false);
        controller.SetProcess(9703, "agy", 9700, t0, isProtected: false);
        controller.SetProcess(9704, "pwsh", 4, t0, isProtected: true); // Separate human terminal
        controller.SetProcess(9705, "uvx", 9703, t0, isProtected: false); // MCP child process

        var worker = new ProjectFolderGuardWorker(
            store,
            cache,
            discovery,
            policyEval,
            NullLogger<ProjectFolderGuardWorker>.Instance,
            syncService,
            processController: controller,
            telemetryRepository: telemetryRepo,
            broadcaster: broadcaster);

        var snap = new DetectedAgentsSnapshotDto(
            Agents:
            [
                // Unhooked custom Python AI agent -> MUST be terminated once.
                new DetectedAgentDto(
                    "ag-py", "Python AI Agent", "python", 9701, AgentRuntimeKind.Cloud, "OpenAI", null,
                    ["api.openai.com"], [], wsDir, "python agent.py", false, null, ws.Id, ws.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9700, ProjectPath: wsDir),
                // Unhooked Aider CLI -> MUST be terminated once.
                new DetectedAgentDto(
                    "ag-aider", "Aider CLI", "aider", 9702, AgentRuntimeKind.Cloud, "Anthropic", null,
                    ["api.anthropic.com"], [], wsDir, "aider --model sonnet", false, null, ws.Id, ws.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9700, ProjectPath: wsDir),
                // Hook-governed Antigravity CLI -> MUST stay alive (governed via .agents/hooks.json).
                new DetectedAgentDto(
                    "ag-agy", "Antigravity CLI", "agy", 9703, AgentRuntimeKind.Cloud, "Google", null,
                    [], [], wsDir, "agy", false, null, ws.Id, ws.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9700, ProjectPath: wsDir, McpChildPids: [9705]),
                // Separate Human shell -> protected / NEVER terminated.
                new DetectedAgentDto(
                    "ag-human", "PowerShell", "pwsh", 9704, AgentRuntimeKind.Local, null, null,
                    [], [], wsDir, "pwsh.exe", false, null, ws.Id, ws.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ProjectPath: wsDir),
                // Standalone MCP server -> NEVER terminated.
                new DetectedAgentDto(
                    "ag-mcp", "sqlite-mcp", "uvx", 9705, AgentRuntimeKind.Local, null, null,
                    [], [], wsDir, "uvx mcp-server-sqlite", false, null, ws.Id, ws.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "MCP Server", IsMcpServer: true, ProjectPath: wsDir)
            ],
            WorkspaceSuggestions: [],
            ScannedAtUtc: t0);

        await worker.EnforceUnhookedAgentsAsync(snap);
        await worker.EnforceUnhookedAgentsAsync(snap); // Second tick must be one-shot (no duplicate messages).

        Assert.Contains(9701, controller.TerminatedPids);
        Assert.Contains(9702, controller.TerminatedPids);
        Assert.DoesNotContain(9703, controller.TerminatedPids);
        Assert.DoesNotContain(9704, controller.TerminatedPids);
        Assert.DoesNotContain(9705, controller.TerminatedPids);

        Assert.Equal(2, controller.WrittenTerminations.Count);
        Assert.All(controller.WrittenTerminations, w =>
            Assert.StartsWith("[AegisX Guardrail] AegisX FORBIDDEN: Unhooked AI agent", w.Message, StringComparison.OrdinalIgnoreCase));

        // Verify telemetry recorded for unhooked containment blocks.
        var blocked = await telemetryRepo.QueryAsync(TelemetryFilter.Blocked, null, 20);
        Assert.Equal(2, blocked.Count(b => string.Equals(b.Tool, "agent_launch", StringComparison.OrdinalIgnoreCase)));

        // When IsGuardAttached == false, unhooked agents MUST NOT be terminated.
        ws.IsGuardAttached = false;
        store.SaveWorkspace(ws);
        cache.ReloadFromStore();

        controller.SetProcess(9706, "python", 9700, t0.AddSeconds(5), isProtected: false);
        var detachedSnap = snap with
        {
            Agents =
            [
                new DetectedAgentDto(
                    "ag-py-2", "Python AI Agent", "python", 9706, AgentRuntimeKind.Cloud, "OpenAI", null,
                    ["api.openai.com"], [], wsDir, "python agent.py", false, null, ws.Id, ws.Name, null, [], t0.AddSeconds(5),
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9700, ProjectPath: wsDir)
            ]
        };
        await worker.EnforceUnhookedAgentsAsync(detachedSnap);
        Assert.DoesNotContain(9706, controller.TerminatedPids);
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_OneShotChildShellTermination_WritesBlockedPrefixOnce()
    {
        using var temp = new TempDirectoryScope("aegisx-oneshot-child");
        var wsDir = temp.CreateSubdirectory("ChildRepo");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-child", agentId: "ag-child");
        ws.IsGuardAttached = true;
        ws.BasicRules.Clear();
        ws.BasicRules.Add(new ToolPermission { Tool = "read_file", Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = "list_directory", Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = "search_file", Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow, IsCustomized = false });
        ws.Agents[0].Permissions.Clear();
        ws.Agents[0].Permissions.Add(new ToolPermission { Tool = "execute_command", Scope = "Run shell", Decision = PolicyRuleDecision.Allow, IsCustomized = true });
        store.SaveWorkspace(ws);

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var controller = new FakeProcessExecutionController();
        var worker = new ProjectFolderGuardWorker(
            store,
            cache,
            discovery,
            policyEval,
            NullLogger<ProjectFolderGuardWorker>.Instance,
            processController: controller);

        var res1 = await worker.EvaluateChildShellCommandAsync(
            9505,
            123456789L,
            "ag-child",
            "Get-ChildItem -Force",
            wsDir,
            "Claude Code",
            9500,
            CancellationToken.None);

        var res2 = await worker.EvaluateChildShellCommandAsync(
            9505,
            123456789L,
            "ag-child",
            "Get-ChildItem -Force",
            wsDir,
            "Claude Code",
            9500,
            CancellationToken.None);

        Assert.Equal("Block", res1.Decision);
        Assert.Equal("Block", res2.Decision);
        var written = Assert.Single(controller.WrittenTerminations);
        Assert.Equal(9505, written.Pid);
        Assert.StartsWith("[AegisX Guardrail] AegisX is blocking this folder", written.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static IOptions<AegisOptions> CreateStorageOptions(TempDirectoryScope temp) =>
        Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = temp.CreateSubdirectory("vault"),
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });
}
