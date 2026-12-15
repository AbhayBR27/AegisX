extern alias HookBridge;
extern alias LaunchShim;
extern alias McpProxy;

using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Native;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace AegisX.Backend.Tests;

public sealed class OsLevelFolderGuardTests
{
    [Fact]
    public void LaunchShim_ParseAndPathResolution_SkipsShimsDirectoryAndParsesExecFlags()
    {
        using var temp = new TempDirectoryScope("aegisx-shim-parse");
        var shimsDir = temp.CreateSubdirectory("shims");
        var toolsDir = temp.CreateSubdirectory("tools");

        // Decoy inside shimsDir MUST be skipped; real binary in toolsDir MUST be selected.
        temp.CreateFile(Path.Combine("shims", "myagent.exe"), "shim");
        var realAgentCmd = temp.CreateFile(Path.Combine("tools", "myagent.cmd"), "@echo off");

        Assert.True(LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.TryParseInvocation(
            ["--exec", "myagent", "--flag", "val with space"],
            processPath: Path.Combine(shimsDir, "AegisX.LaunchShim.exe"),
            out var execInv,
            out _));
        Assert.Equal("myagent", execInv.Target);
        Assert.Equal(["--flag", "val with space"], execInv.TargetArgs);
        Assert.True(execInv.IsExplicitExec);

        Assert.True(LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.TryParseInvocation(
            ["--help"],
            processPath: Path.Combine(shimsDir, "myagent.exe"),
            out var aliasInv,
            out _));
        Assert.Equal("myagent", aliasInv.Target);
        Assert.Equal(["--help"], aliasInv.TargetArgs);
        Assert.False(aliasInv.IsExplicitExec);

        var pathEnv = $"{shimsDir};{toolsDir}";
        var resolved = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.ResolveRealTarget(
            "myagent",
            pathEnv,
            ".EXE;.CMD;.BAT",
            shimsDir);

        Assert.Equal(Path.GetFullPath(realAgentCmd), resolved, ignoreCase: true);
    }

    [Fact]
    public async Task AgentShimService_DeploysOnlyInstalledTools_AndPrependPathIsIdempotent()
    {
        using var temp = new TempDirectoryScope("aegisx-agent-shim-svc");
        var shimsDir = temp.CreateSubdirectory("shims");
        var userToolsDir = temp.CreateSubdirectory("user-tools");

        var launchShimExe = FindBuiltLaunchShimExecutable();
        Assert.True(File.Exists(launchShimExe), $"Built AegisX.LaunchShim.exe not found at '{launchShimExe}'.");

        // Install only 2 known CLI commands in isolated PATH.
        temp.CreateFile(Path.Combine("user-tools", "claude.cmd"), "@echo off\r\necho ok");
        temp.CreateFile(Path.Combine("user-tools", "gemini.exe"), "fake");

        // Pre-seed a stale shim that is no longer installed on PATH.
        temp.CreateFile(Path.Combine("shims", "aider.exe"), "stale");

        var svc = new AgentShimService(
            NullLogger<AgentShimService>.Instance,
            shimsDirOverride: shimsDir,
            shimBinarySourceOverride: launchShimExe,
            pathEnvironmentOverride: $"{shimsDir};{userToolsDir}",
            modifyUserRegistry: false);

        await svc.EnsureShimsSynchronizedAsync();

        Assert.True(File.Exists(Path.Combine(shimsDir, "AegisX.LaunchShim.exe")));
        Assert.True(File.Exists(Path.Combine(shimsDir, "claude.exe")));
        Assert.True(File.Exists(Path.Combine(shimsDir, "gemini.exe")));
        Assert.False(File.Exists(Path.Combine(shimsDir, "codex.exe")));
        Assert.False(File.Exists(Path.Combine(shimsDir, "aider.exe")));

        var updated1 = AgentShimService.PrependDirectoryToPathString(@"C:\Windows\System32;C:\Tools", shimsDir, out bool changed1);
        Assert.True(changed1);
        Assert.StartsWith(Path.GetFullPath(shimsDir), updated1, StringComparison.OrdinalIgnoreCase);

        var updated2 = AgentShimService.PrependDirectoryToPathString(updated1, shimsDir, out bool changed2);
        Assert.False(changed2);
        Assert.Equal(updated1, updated2);
    }

    [Fact]
    public async Task NtfsAgentGuardService_And_LaunchShim_EnforceKernelIsolationOnArbitraryTempFolder()
    {
        using var temp = new TempDirectoryScope("aegisx-ntfs-kernel");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var guardedDir = temp.CreateSubdirectory("arbitrary-ws");
        var secretFile = temp.CreateFile(Path.Combine("arbitrary-ws", "src", "secret.txt"), "top-secret-data");
        var rulesFile = temp.CreateFile(Path.Combine("arbitrary-ws", WorkspaceClassFolderSyncService.ClassFolderName, "rules.md"), "# guard rules");
        var unguardedDir = temp.CreateSubdirectory("other-unguarded-ws");
        var otherFile = temp.CreateFile(Path.Combine("other-unguarded-ws", "public.txt"), "public-ok");

        var launchShimExe = FindBuiltLaunchShimExecutable();
        Assert.True(File.Exists(launchShimExe), $"Built AegisX.LaunchShim.exe not found at '{launchShimExe}'.");

        var guardService = new NtfsAgentGuardService(NullLogger<NtfsAgentGuardService>.Instance);
        var workspace = new ProjectWorkspace
        {
            Id = "ws-os-test",
            Name = "Temp Guard Test",
            Path = guardedDir,
            IsGuardAttached = true,
            BasicRules =
            [
                new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block },
                new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block },
                new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block }
            ]
        };

        try
        {
            // 1. Both read_file & list_directory blocked while IsGuardAttached = true
            await guardService.SyncWorkspaceAsync(workspace);

            // Human unrestricted check: verify direct read/list succeeds when test runner itself
            // is running under a normal unrestricted user token (not inherited from AegisX.LaunchShim).
            if (!new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId))
            {
                Assert.NotEmpty(Directory.GetFiles(guardedDir, "*", SearchOption.AllDirectories));
                Assert.Equal("top-secret-data", File.ReadAllText(secretFile));
            }

            var probeBothBlocked = await RunRestrictedProbeAsync(launchShimExe, guardedDir, secretFile, rulesFile, otherFile);
            Assert.Contains("LIST=DENIED", probeBothBlocked, StringComparison.Ordinal);
            Assert.Contains("READ=DENIED", probeBothBlocked, StringComparison.Ordinal);
            Assert.True(probeBothBlocked.Contains("META=OK", StringComparison.Ordinal), $"Unexpected probeBothBlocked output:\n{probeBothBlocked}\n--- ICACLS ---\n{RunIcacls(guardedDir)}");
            Assert.Contains("OTHER=OK", probeBothBlocked, StringComparison.Ordinal);

            // 2. Selective: list_directory = Block, read_file = Allow
            workspace.BasicRules[0].Decision = PolicyRuleDecision.Allow;
            workspace.BasicRules[1].Decision = PolicyRuleDecision.Block;
            await guardService.SyncWorkspaceAsync(workspace);

            var probeListOnlyBlocked = await RunRestrictedProbeAsync(launchShimExe, guardedDir, secretFile, rulesFile, otherFile);
            Assert.Contains("LIST=DENIED", probeListOnlyBlocked, StringComparison.Ordinal);
            Assert.Contains("READ=OK", probeListOnlyBlocked, StringComparison.Ordinal);

            // 3. Selective: read_file = Block, list_directory = Allow
            workspace.BasicRules[0].Decision = PolicyRuleDecision.Block;
            workspace.BasicRules[1].Decision = PolicyRuleDecision.Allow;
            await guardService.SyncWorkspaceAsync(workspace);

            var probeReadOnlyBlocked = await RunRestrictedProbeAsync(launchShimExe, guardedDir, secretFile, rulesFile, otherFile);
            Assert.Contains("LIST=OK", probeReadOnlyBlocked, StringComparison.Ordinal);
            Assert.Contains("READ=DENIED", probeReadOnlyBlocked, StringComparison.Ordinal);

            // 4. Detach guard: MUST strip all S-1-5-12 ACEs and restore full access
            workspace.IsGuardAttached = false;
            await guardService.SyncWorkspaceAsync(workspace);

            var probeDetached = await RunRestrictedProbeAsync(launchShimExe, guardedDir, secretFile, rulesFile, otherFile);
            Assert.Contains("LIST=OK", probeDetached, StringComparison.Ordinal);
            Assert.Contains("READ=OK", probeDetached, StringComparison.Ordinal);
            Assert.False(HasRestrictedSidAce(guardedDir));
            Assert.False(HasRestrictedSidAce(Path.Combine(guardedDir, WorkspaceClassFolderSyncService.ClassFolderName)));
        }
        finally
        {
            await guardService.ClearWorkspaceAsync(guardedDir);
        }
    }

    [Fact]
    public async Task LaunchShim_CopiedAliasApphost_ExecutesRealTargetWithRestrictedTokenAndExitCode()
    {
        using var temp = new TempDirectoryScope("aegisx-alias-apphost");
        var shimsDir = temp.CreateSubdirectory("shims");
        var realBinDir = temp.CreateSubdirectory("realbin");

        var launchShimExe = FindBuiltLaunchShimExecutable();
        Assert.True(File.Exists(launchShimExe));
        var sourceDir = Path.GetDirectoryName(launchShimExe)!;

        foreach (var fileName in new[]
                 {
                     "AegisX.LaunchShim.exe",
                     "AegisX.LaunchShim.dll",
                     "AegisX.LaunchShim.runtimeconfig.json",
                     "AegisX.LaunchShim.deps.json"
                 })
        {
            var src = Path.Combine(sourceDir, fileName);
            if (File.Exists(src))
            {
                File.Copy(src, Path.Combine(shimsDir, fileName), overwrite: true);
            }
        }

        // Copy unmodified apphost under a custom tool alias name.
        var aliasExe = Path.Combine(shimsDir, "testshim.exe");
        File.Copy(launchShimExe, aliasExe, overwrite: true);

        // Downstream target in realBinDir with the same command name (ASCII/UTF-8 without BOM for cmd.exe).
        var targetCmdPath = Path.Combine(realBinDir, "testshim.cmd");
        File.WriteAllText(
            targetCmdPath,
            "@echo off\r\necho ALIAS_ARG=%~1\r\nexit /b 42\r\n",
            new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        var psi = new ProcessStartInfo
        {
            FileName = aliasExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = temp.Path
        };
        psi.ArgumentList.Add("alpha-arg");
        var currentPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        psi.Environment["PATH"] = $"{shimsDir};{realBinDir};{currentPath}";

        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task? mockPipeServerTask = null;
        string defaultEndpoint = PipeEndpointHelper.ResolveEndpoint(PipeEndpointHelper.DefaultEndpoint, scopeByUserSid: true);
        if (!DaemonCleanExitState.IsDaemonPipeListening(defaultEndpoint))
        {
            string pipeName = PipeEndpointHelper.ExtractPipeName(defaultEndpoint);
            var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            var connectTask = server.WaitForConnectionAsync(serverCts.Token);
            mockPipeServerTask = Task.Run(async () =>
            {
                await using (server)
                {
                    await connectTask;
                    using var stream = new NdjsonPipeStream(server, leaveOpen: true);
                    var req = await stream.ReadEnvelopeAsync(serverCts.Token);
                    if (req is not null)
                    {
                        var reply = IpcEnvelope.CreateReply(
                            req.Id,
                            IpcMessageTypes.CliGuardPreLaunchResult,
                            new CliPreLaunchResponse(Allow: true, Reason: "test-allow", RequestId: req.Id, Mode: CliExecutionMode.Allow));
                        await stream.WriteEnvelopeAsync(reply, serverCts.Token);
                    }
                }
            }, serverCts.Token);
        }

        using var proc = Process.Start(psi)!;
        string stdout = await proc.StandardOutput.ReadToEndAsync();
        string stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        if (mockPipeServerTask is not null)
        {
            serverCts.CancelAfter(500);
            try { await mockPipeServerTask; } catch { }
        }

        Assert.Equal(42, proc.ExitCode);
        Assert.Contains("ALIAS_ARG=alpha-arg", stdout, StringComparison.Ordinal);
        Assert.True(string.IsNullOrWhiteSpace(stderr), $"Unexpected stderr: {stderr}");
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_PreservesRestrictedAgent_FailsClosedOnUnrestrictedAgent_AndLeavesHumanShellUntouched()
    {
        using var temp = new TempDirectoryScope("aegisx-token-worker");
        var wsDir = temp.CreateSubdirectory("guarded-temp-project");

        var options = CreateStorageOptions(temp);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var workspace = new ProjectWorkspace
        {
            Id = "ws-token-guard",
            Name = "Token Guard Project",
            Path = wsDir,
            IsGuardAttached = true,
            BasicRules =
            [
                new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block },
                new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow },
                new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow }
            ]
        };
        store.SaveWorkspace(workspace);

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var controller = new FakeProcessExecutionController();
        var t0 = DateTimeOffset.UtcNow;
        controller.SetProcess(9100, "pwsh.exe", 1, t0, isProtected: true);
        controller.SetProcess(9101, "node.exe", 9100, t0, isProtected: false);
        controller.SetProcess(9202, "python.exe", 9100, t0, isProtected: false);

        var tokenInspector = new StubTokenInspector(restrictedPids: [9101]);

        var worker = new ProjectFolderGuardWorker(
            store,
            cache,
            new StubDiscoveryService(),
            new StubPolicyEvaluationService(),
            NullLogger<ProjectFolderGuardWorker>.Instance,
            processController: controller,
            tokenInspector: tokenInspector);

        var snapshot = new DetectedAgentsSnapshotDto(
            Agents:
            [
                new DetectedAgentDto(
                    "det-restricted", "Shimmed CLI", "node.exe", 9101, AgentRuntimeKind.Cloud, "OpenAI", null,
                    ["api.openai.com"], [], wsDir, "node cli.js", false, null, workspace.Id, workspace.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9100, ProjectPath: wsDir),
                new DetectedAgentDto(
                    "det-unrestricted", "Custom Unshimmed CLI", "python.exe", 9202, AgentRuntimeKind.Cloud, "OpenAI", null,
                    ["api.openai.com"], [], wsDir, "python agent.py", false, null, workspace.Id, workspace.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9100, ProjectPath: wsDir),
                new DetectedAgentDto(
                    "det-shell", "PowerShell", "pwsh.exe", 9100, AgentRuntimeKind.Local, null, null,
                    [], [], wsDir, "pwsh.exe", false, null, workspace.Id, workspace.Name, null, [], t0,
                    AgentSourceType.CLI, AgentArchetype: "Agentic CLI", ProjectPath: wsDir)
            ],
            WorkspaceSuggestions: [],
            ScannedAtUtc: t0);

        await worker.EnforceUnhookedAgentsAsync(snapshot);

        // Restricted-token agent (9101) and shell (9100) MUST NOT be terminated.
        Assert.DoesNotContain(controller.WrittenTerminations, w => w.Pid == 9101 || w.Pid == 9100);
        // Unsandboxed/unhooked agent (9202) MUST fail closed via terminal error + termination.
        var killed = Assert.Single(controller.WrittenTerminations);
        Assert.Equal(9202, killed.Pid);
        Assert.Contains("[AegisX Guardrail]", killed.Message, StringComparison.Ordinal);

        // Verify ProcessTokenNative never throws on invalid PIDs and accurately inspects real tokens.
        var realInspector = new ProcessTokenNative();
        Assert.False(realInspector.IsProcessTokenRestricted(0));
        Assert.False(realInspector.IsProcessTokenRestricted(-1));
    }

    [Fact]
    public void KernelProcessGraphService_DetectsAegisShimPath_Correctly()
    {
        var shimsDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AegisX",
            "shims");

        Assert.True(KernelProcessGraphService.IsAegisShimExecutablePath(Path.Combine(shimsDir, "agy.exe")));
        Assert.False(KernelProcessGraphService.IsAegisShimExecutablePath(Path.Combine(@"C:\Tools", "agy.exe")));
        Assert.False(KernelProcessGraphService.IsAegisShimExecutablePath(null));
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_IdleRestrictedAgentWithBlockedBasicRules_NeverQueuesApprovalTimeout_OrWipesConsole()
    {
        using var temp = new TempDirectoryScope("aegisx-idle-restricted");
        var wsDir = temp.CreateSubdirectory("guarded-repo");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-idle-safe", agentId: "ag-idle-safe");
        ws.IsGuardAttached = true;
        ws.BasicRules.Clear();
        ws.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        ws.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block, IsCustomized = false });
        // Default non-customized Ask baseline on execute_command MUST NEVER cause a 60s timeout in child-shell monitoring.
        ws.Agents[0].Permissions.Clear();
        ws.Agents[0].Permissions.Add(new ToolPermission { Tool = ToolActionMapper.ExecuteCommand, Scope = "Terminal", Decision = PolicyRuleDecision.Ask, IsCustomized = false });
        store.SaveWorkspace(ws);

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);

        var controller = new FakeProcessExecutionController();
        var tokenInspector = new StubTokenInspector(restrictedPids: [9301]);
        var worker = new ProjectFolderGuardWorker(
            store,
            cache,
            new StubDiscoveryService(),
            policyEval,
            NullLogger<ProjectFolderGuardWorker>.Instance,
            processController: controller,
            tokenInspector: tokenInspector);

        var res = await worker.EvaluateChildShellCommandAsync(
            childPid: 9302,
            createTimeTicks: 55555L,
            agentId: ws.Agents[0].Id,
            commandLine: "cmd.exe /c echo helper-probe",
            workspacePath: wsDir,
            agentName: ws.Agents[0].Name,
            parentShellPid: 9300,
            suppressConsoleAttach: true,
            suppressUnconfiguredAskPrompt: true,
            suppressShellBasicRuleInheritance: true,
            CancellationToken.None);

        Assert.Equal("Allow", res.Decision);
        Assert.Equal(TelemetryDecision.Allowed, res.TelemetryDecision);
        Assert.DoesNotContain("timed out", res.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(approvalQueue.GetPendingApprovals());
        Assert.Empty(controller.WrittenTerminations);
        Assert.Empty(controller.TerminatedPids);
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_CustomizedBlockOnChildShell_TerminatesChildQuietlyWithoutConsoleWipe()
    {
        using var temp = new TempDirectoryScope("aegisx-quiet-child-kill");
        var wsDir = temp.CreateSubdirectory("guarded-repo");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-quiet-kill", agentId: "ag-quiet-kill");
        ws.IsGuardAttached = true;
        ws.Agents[0].Permissions.Clear();
        ws.Agents[0].Permissions.Add(new ToolPermission { Tool = ToolActionMapper.ExecuteCommand, Scope = "Terminal", Decision = PolicyRuleDecision.Allow, IsCustomized = true });
        ws.Agents[0].ShellRegexPatterns.Add("rm\\s+-rf");
        store.SaveWorkspace(ws);

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);

        var controller = new FakeProcessExecutionController();
        var t0 = DateTimeOffset.UtcNow;
        controller.SetProcess(9400, "pwsh.exe", 1, t0, isProtected: true);
        controller.SetProcess(9401, "node.exe", 9400, t0, isProtected: false);
        controller.SetProcess(9402, "cmd.exe", 9401, t0, isProtected: false);

        var worker = new ProjectFolderGuardWorker(
            store,
            cache,
            new StubDiscoveryService(),
            policyEval,
            NullLogger<ProjectFolderGuardWorker>.Instance,
            processController: controller,
            tokenInspector: new StubTokenInspector(restrictedPids: [9401]));

        var res = await worker.EvaluateChildShellCommandAsync(
            childPid: 9402,
            createTimeTicks: 77777L,
            agentId: ws.Agents[0].Id,
            commandLine: "cmd.exe /c rm -rf .",
            workspacePath: wsDir,
            agentName: ws.Agents[0].Name,
            parentShellPid: 9400,
            suppressConsoleAttach: true,
            suppressUnconfiguredAskPrompt: true,
            suppressShellBasicRuleInheritance: true,
            CancellationToken.None);

        Assert.Equal("Block", res.Decision);
        Assert.Equal(TelemetryDecision.Blocked, res.TelemetryDecision);
        // MUST terminate only blocked child PID quietly without attaching/wiping parent TUI console!
        Assert.Empty(controller.WrittenTerminations);
        Assert.Equal([9402], controller.TerminatedPids);
    }

    [Fact]
    public void ProjectFolderGuardWorker_IsLaunchShimWrapperProcess_SkipsShimAndCmdLauncherChain()
    {
        var liveParentByPid = new Dictionary<int, int>
        {
            [500] = 1,
            [501] = 500,
            [502] = 501,
            [600] = 1,
            [601] = 600
        };
        var liveImageByPid = new Dictionary<int, string>
        {
            [500] = "pwsh.exe",
            [501] = "AegisX.LaunchShim.exe",
            [502] = "cmd.exe",
            [600] = "pwsh.exe",
            [601] = "cmd.exe"
        };

        Assert.True(ProjectFolderGuardWorker.IsLaunchShimWrapperProcess(501, 500, "aegisx.launchshim", liveParentByPid, liveImageByPid));
        Assert.True(ProjectFolderGuardWorker.IsLaunchShimWrapperProcess(502, 501, "cmd", liveParentByPid, liveImageByPid));
        Assert.False(ProjectFolderGuardWorker.IsLaunchShimWrapperProcess(601, 600, "cmd", liveParentByPid, liveImageByPid));
    }

    [Fact]
    public void RestrictedTokenRunner_NpmCmdWrapper_ResolvesDirectNodeWithoutCmdLayer_AndFallsBackForCustomCmd()
    {
        using var temp = new TempDirectoryScope("aegisx-npm-unwrap");
        var shimsDir = temp.CreateSubdirectory("shims");
        var npmDir = temp.CreateSubdirectory("npm");
        var fakeNode = temp.CreateFile(Path.Combine("npm", "node.exe"), "node-placeholder");
        var entryJs = temp.CreateFile(Path.Combine("npm", "node_modules", "@vendor", "cli", "bin", "index.js"), "console.log('ok');");

        var npmCmdPath = Path.Combine(npmDir, "mycli.cmd");
        File.WriteAllText(
            npmCmdPath,
            "@ECHO off\r\n" +
            "endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" --no-warnings \"%dp0%\\node_modules\\@vendor\\cli\\bin\\index.js\" %*\r\n");

        var directSpawn = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.BuildSpawnCommand(
            npmCmdPath,
            ["--project", "my repo"],
            pathEnv: npmDir,
            excludedDirectories: [shimsDir]);

        Assert.Equal(Path.GetFullPath(fakeNode), directSpawn.ApplicationName, ignoreCase: true);
        Assert.DoesNotContain("cmd.exe", directSpawn.CommandLine, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("--no-warnings", directSpawn.CommandLine, StringComparison.Ordinal);
        Assert.Contains(Path.GetFullPath(entryJs), directSpawn.CommandLine, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"my repo\"", directSpawn.CommandLine, StringComparison.Ordinal);

        // Non-standard batch wrapper MUST still fall back cleanly to cmd.exe /d /c
        var customCmdPath = Path.Combine(npmDir, "custom.cmd");
        File.WriteAllText(customCmdPath, "@echo off\r\necho hello\r\n");

        var fallbackSpawn = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.BuildSpawnCommand(
            customCmdPath,
            ["arg1"],
            pathEnv: npmDir,
            excludedDirectories: [shimsDir]);

        Assert.Contains("cmd.exe", fallbackSpawn.ApplicationName ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("/d /c", fallbackSpawn.CommandLine, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AgentShimService_RefreshesChangedShimArtifacts_EvenWithIdenticalByteLength()
    {
        using var temp = new TempDirectoryScope("aegisx-shim-hash-refresh");
        var srcDir = temp.CreateSubdirectory("src");
        var shimsDir = temp.CreateSubdirectory("shims");
        var toolsDir = temp.CreateSubdirectory("tools");

        var srcExe = temp.CreateFile(Path.Combine("src", "AegisX.LaunchShim.exe"), "EXE_V1");
        var srcDll = temp.CreateFile(Path.Combine("src", "AegisX.LaunchShim.dll"), "DLL_CONTENT_V1");
        temp.CreateFile(Path.Combine("tools", "claude.exe"), "real");

        // Pre-seed same-length stale DLL & older timestamp in destination.
        temp.CreateFile(Path.Combine("shims", "AegisX.LaunchShim.dll"), "DLL_CONTENT_V0");
        File.SetLastWriteTimeUtc(Path.Combine(shimsDir, "AegisX.LaunchShim.dll"), DateTime.UtcNow.AddMinutes(5));

        var svc = new AgentShimService(
            NullLogger<AgentShimService>.Instance,
            shimsDirOverride: shimsDir,
            shimBinarySourceOverride: srcExe,
            pathEnvironmentOverride: $"{shimsDir};{toolsDir}",
            modifyUserRegistry: false);

        await svc.EnsureShimsSynchronizedAsync();

        Assert.Equal("DLL_CONTENT_V1", File.ReadAllText(Path.Combine(shimsDir, "AegisX.LaunchShim.dll")));
        Assert.Equal("EXE_V1", File.ReadAllText(Path.Combine(shimsDir, "claude.exe")));
        Assert.True(File.Exists(srcDll));
    }

    [Fact]
    public async Task NtfsAgentGuard_GeneralizedMetadataAndNestedFoldersWithSpaces_BlocksRestrictedButLeavesHumanUnrestricted()
    {
        using var temp = new TempDirectoryScope("aegisx-meta-spaces");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var launchShimExe = FindBuiltLaunchShimExecutable();
        if (!File.Exists(launchShimExe))
        {
            return;
        }

        var guardedDir = temp.CreateSubdirectory("guarded folder with spaces");
        var nestedDir = Directory.CreateDirectory(Path.Combine(guardedDir, "nested sub dir")).FullName;
        var rootSecret = temp.CreateFile(Path.Combine("guarded folder with spaces", "root secret.txt"), "root-secret");
        var nestedSecret = temp.CreateFile(Path.Combine("guarded folder with spaces", "nested sub dir", "secret note.txt"), "nested-secret");
        var rulesFile = temp.CreateFile(
            Path.Combine("guarded folder with spaces", WorkspaceClassFolderSyncService.ClassFolderName, "rules.md"),
            "# Rules\n");

        var guardService = new NtfsAgentGuardService(NullLogger<NtfsAgentGuardService>.Instance);
        var workspace = TestFactories.CreateWorkspace(guardedDir, workspaceId: "ws-meta-spaces", agentId: "ag-meta-spaces");
        workspace.IsGuardAttached = true;
        workspace.BasicRules.Clear();
        workspace.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block });
        workspace.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block });
        workspace.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block });

        try
        {
            await guardService.SyncWorkspaceAsync(workspace);

            // Human/unrestricted access MUST remain 100% unrestricted.
            if (!new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId))
            {
                Assert.NotEmpty(Directory.GetFiles(guardedDir, "*", SearchOption.AllDirectories));
                Assert.Equal("nested-secret", File.ReadAllText(nestedSecret));
                Assert.True(new FileInfo(nestedSecret).Length > 0);
                Assert.True(File.Exists(rootSecret));
            }

            var probeBlocked = await RunMetadataProbeAsync(launchShimExe, guardedDir, nestedDir, nestedSecret, rulesFile);
            Assert.Contains("LIST_ROOT=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("LIST_SUB=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("READ_NESTED=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("EXISTS_NESTED=FALSE", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("ATTR=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("GI_SUB=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("GI_FILE=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("TP_NESTED=FALSE", probeBlocked, StringComparison.Ordinal);
            Assert.True(probeBlocked.Contains("META=OK", StringComparison.Ordinal), $"Unexpected probeBlocked output:\n{probeBlocked}");

            // Detaching guard must strip S-1-5-12 ACLs completely and restore full access.
            workspace.IsGuardAttached = false;
            await guardService.SyncWorkspaceAsync(workspace);

            var probeDetached = await RunMetadataProbeAsync(launchShimExe, guardedDir, nestedDir, nestedSecret, rulesFile);
            Assert.Contains("LIST_ROOT=OK", probeDetached, StringComparison.Ordinal);
            Assert.Contains("LIST_SUB=OK", probeDetached, StringComparison.Ordinal);
            Assert.Contains("READ_NESTED=OK", probeDetached, StringComparison.Ordinal);
            Assert.Contains("EXISTS_NESTED=TRUE", probeDetached, StringComparison.Ordinal);
            Assert.Contains("ATTR=OK", probeDetached, StringComparison.Ordinal);
            Assert.Contains("GI_FILE=OK", probeDetached, StringComparison.Ordinal);
            Assert.Contains("TP_NESTED=TRUE", probeDetached, StringComparison.Ordinal);
            Assert.False(HasRestrictedSidAce(guardedDir));
            Assert.False(HasRestrictedSidAce(Path.Combine(guardedDir, WorkspaceClassFolderSyncService.ClassFolderName)));
        }
        finally
        {
            await guardService.ClearWorkspaceAsync(guardedDir);
        }
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_BlockedSearchCommand_QuietlyTerminatesChildAndClassifiesMetadataCmdlets()
    {
        Assert.Contains(ToolActionMapper.SearchFile, ToolActionMapper.ClassifyShellBasicTools("Get-Item -LiteralPath secret.txt"));
        Assert.Contains(ToolActionMapper.SearchFile, ToolActionMapper.ClassifyShellBasicTools("Test-Path 'nested/secret.txt'"));
        Assert.Contains(ToolActionMapper.SearchFile, ToolActionMapper.ClassifyShellBasicTools("[System.IO.File]::Exists('a.txt')"));
        Assert.Contains(ToolActionMapper.SearchFile, ToolActionMapper.ClassifyShellBasicTools("Select-String -Pattern token ."));

        using var temp = new TempDirectoryScope("aegisx-search-quiet");
        var wsDir = temp.CreateSubdirectory("search guarded repo");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-search-quiet", agentId: "ag-search-quiet");
        ws.IsGuardAttached = true;
        foreach (var p in ws.Agents[0].Permissions.Where(p => ToolActionMapper.IsBasicRuleTool(p.Tool)).ToList())
        {
            ws.Agents[0].Permissions.Remove(p);
        }
        ws.BasicRules.Clear();
        foreach (var r in ToolActionMapper.NormalizeBasicRules(
        [
            new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow },
            new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow },
            new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block }
        ]))
        {
            ws.BasicRules.Add(r);
        }
        store.SaveWorkspace(ws);

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);

        var controller = new FakeProcessExecutionController();
        var t0 = DateTimeOffset.UtcNow;
        controller.SetProcess(9500, "pwsh.exe", 1, t0, isProtected: true);
        controller.SetProcess(9501, "node.exe", 9500, t0, isProtected: false);
        controller.SetProcess(9502, "powershell.exe", 9501, t0, isProtected: false);

        var worker = new ProjectFolderGuardWorker(
            store,
            cache,
            new StubDiscoveryService(),
            policyEval,
            NullLogger<ProjectFolderGuardWorker>.Instance,
            processController: controller,
            tokenInspector: new StubTokenInspector(restrictedPids: [9501]));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var res = await worker.EvaluateChildShellCommandAsync(
            childPid: 9502,
            createTimeTicks: 88888L,
            agentId: ws.Agents[0].Id,
            commandLine: "powershell.exe -NoProfile -Command \"Select-String -Pattern secret root.txt\"",
            workspacePath: wsDir,
            agentName: ws.Agents[0].Name,
            parentShellPid: 9500,
            suppressConsoleAttach: true,
            suppressUnconfiguredAskPrompt: true,
            suppressShellBasicRuleInheritance: true,
            CancellationToken.None,
            toolOverride: ToolActionMapper.SearchFile);
        sw.Stop();

        Assert.Equal("Block", res.Decision);
        Assert.Equal(TelemetryDecision.Blocked, res.TelemetryDecision);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"Search enforcement took too long: {sw.Elapsed.TotalMilliseconds:F1}ms");
        Assert.Empty(approvalQueue.GetPendingApprovals());
        Assert.Empty(controller.WrittenTerminations);
        Assert.Equal([9502], controller.TerminatedPids);
    }

    [Fact]
    public async Task WorkspacePolicyService_RapidGuardAndRuleToggles_ReturnsFastAndCoalescesLatestState()
    {
        using var temp = new TempDirectoryScope("aegisx-rapid-toggle");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var wsDir = temp.CreateSubdirectory("rapid toggle folder");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var logger = new CapturingLogger<WorkspacePolicyService>();
        var syncLogger = new CapturingLogger<WorkspaceClassFolderSyncService>();
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var osGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(syncLogger);

        using var policyService = new WorkspacePolicyService(
            store,
            telemetryRepo,
            sessionRepo,
            proxyRepo,
            proxyLifecycle,
            approvalQueue,
            broadcaster,
            options,
            logger,
            cache,
            discoveryService: new StubDiscoveryService(),
            boundaryRepository: boundaryRepo,
            mcpWrapper: null,
            folderGuardWatcher: null,
            cliExecutionGuard: null,
            classFolderSync: classFolderSync,
            osGuard: osGuard,
            agentShimService: null);

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-rapid", agentId: "ag-rapid");
        ws.IsGuardAttached = false;
        store.SaveWorkspace(ws);
        cache.ReloadFromStore();

        try
        {
            // Warm JIT once, then verify 5 rapid toggling operations each complete quickly and converge cleanly.
            var warm = await policyService.SetWorkspaceGuardAttachedAsync(new WorkspaceSetGuardAttachedRequest(ws.Id, true));
            Assert.True(warm.Ok);

            var timingsMs = new List<double>();
            bool[] attachStates = [false, true, false, true, true];
            PolicyRuleDecision[] readStates = [PolicyRuleDecision.Block, PolicyRuleDecision.Allow, PolicyRuleDecision.Block, PolicyRuleDecision.Allow, PolicyRuleDecision.Block];

            for (int i = 0; i < 5; i++)
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var guardRes = await policyService.SetWorkspaceGuardAttachedAsync(
                    new WorkspaceSetGuardAttachedRequest(ws.Id, attachStates[i]));
                Assert.True(guardRes.Ok);

                var rulesRes = await policyService.UpdateWorkspaceBasicRulesAsync(
                    new WorkspaceUpdateBasicRulesRequest(
                        ws.Id,
                        [
                            new ToolPermissionDto(ToolActionMapper.ReadFile, "Workspace Root", readStates[i], false),
                            new ToolPermissionDto(ToolActionMapper.ListDirectory, "Workspace Root", readStates[i], false),
                            new ToolPermissionDto(ToolActionMapper.SearchFile, "Workspace Root", readStates[i], false)
                        ]));
                Assert.True(rulesRes.Ok);
                sw.Stop();
                timingsMs.Add(sw.Elapsed.TotalMilliseconds);
            }

            Assert.All(timingsMs, elapsed => Assert.True(elapsed < 250, $"Fast-path toggle+rule update exceeded budget: {elapsed:F1}ms"));

            // RuleSnapshotCache must already hold the exact final state synchronously on return.
            var cachedWs = cache.Current.Workspaces.First(w => w.Id == ws.Id);
            Assert.True(cachedWs.IsGuardAttached);
            Assert.All(cachedWs.BasicRules, r => Assert.Equal(PolicyRuleDecision.Block, r.Decision));

            // Coalesced background OS/disk sync must converge cleanly onto the final guarded state.
            await policyService.FlushPendingWorkspaceSyncsAsync();
            Assert.True(HasRestrictedSidAce(wsDir), $"Expected S-1-5-12 ACE on '{wsDir}'. Cache attached={cachedWs.IsGuardAttached}, Store attached={store.GetWorkspace(ws.Id)?.IsGuardAttached}.");
            var expectedRulesMd = Path.Combine(wsDir, WorkspaceClassFolderSyncService.ClassFolderName, "rules.md");
            var classEntries = Directory.Exists(Path.Combine(wsDir, WorkspaceClassFolderSyncService.ClassFolderName))
                ? string.Join(", ", Directory.GetFiles(Path.Combine(wsDir, WorkspaceClassFolderSyncService.ClassFolderName)))
                : "<no .agent-rules dir>";
            Assert.True(File.Exists(expectedRulesMd), $"Expected '{expectedRulesMd}' to exist. Found: {classEntries}\nLogs:\n{string.Join("\n", logger.Messages.Concat(syncLogger.Messages).Concat(guardLogger.Messages))}");
        }
        finally
        {
            await osGuard.ClearWorkspaceAsync(wsDir);
        }
    }

    private static async Task<string> RunMetadataProbeAsync(
        string launchShimExe,
        string guardedDir,
        string nestedDir,
        string nestedSecretFile,
        string rulesFile)
    {
        var ps =
            $"$g = '{EscapeSingleQuotes(guardedDir)}'; " +
            $"$sub = '{EscapeSingleQuotes(nestedDir)}'; " +
            $"$nf = '{EscapeSingleQuotes(nestedSecretFile)}'; " +
            $"$m = '{EscapeSingleQuotes(rulesFile)}'; " +
            "try { $null = [System.IO.Directory]::GetFiles($g); Write-Output 'LIST_ROOT=OK' } catch [System.UnauthorizedAccessException] { Write-Output 'LIST_ROOT=DENIED' }; " +
            "try { $null = [System.IO.Directory]::GetFiles($sub); Write-Output 'LIST_SUB=OK' } catch [System.UnauthorizedAccessException] { Write-Output 'LIST_SUB=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($nf); Write-Output 'READ_NESTED=OK' } catch [System.UnauthorizedAccessException] { Write-Output 'READ_NESTED=DENIED' }; " +
            "if ([System.IO.File]::Exists($nf)) { Write-Output 'EXISTS_NESTED=TRUE' } else { Write-Output 'EXISTS_NESTED=FALSE' }; " +
            "try { $null = [System.IO.File]::GetAttributes($nf); Write-Output 'ATTR=OK' } catch [System.UnauthorizedAccessException] { Write-Output 'ATTR=DENIED' } catch { Write-Output 'ATTR=DENIED' }; " +
            "try { Get-Item -LiteralPath $sub -ErrorAction Stop | Out-Null; Write-Output 'GI_SUB=OK' } catch { Write-Output 'GI_SUB=DENIED' }; " +
            "try { Get-Item -LiteralPath $nf -ErrorAction Stop | Out-Null; Write-Output 'GI_FILE=OK' } catch { Write-Output 'GI_FILE=DENIED' }; " +
            "if (Test-Path -LiteralPath $nf) { Write-Output 'TP_NESTED=TRUE' } else { Write-Output 'TP_NESTED=FALSE' }; " +
            "try { $null = [System.IO.File]::ReadAllText($m); Write-Output 'META=OK' } catch { Write-Output ('META=ERR:' + $_.Exception.GetType().Name + ':' + $_.Exception.Message) }";

        var systemPs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        var psi = new ProcessStartInfo
        {
            FileName = launchShimExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetTempPath()
        };
        psi.ArgumentList.Add("--exec");
        psi.ArgumentList.Add(systemPs);
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(ps);

        using var proc = Process.Start(psi)!;
        string stdout = await proc.StandardOutput.ReadToEndAsync();
        string stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"Metadata probe failed (exit={proc.ExitCode}): stdout='{stdout}', stderr='{stderr}'");
        return stdout;
    }

    [Fact]
    public async Task NtfsAgentGuard_AllSevenCommandRulesAndCleanup_BlocksRestrictedAllowsHumanAndStripsAllOnDetach()
    {
        using var temp = new TempDirectoryScope("aegisx-7cmds-spaces");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var launchShimExe = FindBuiltLaunchShimExecutable();
        if (!File.Exists(launchShimExe))
        {
            return;
        }

        var guardedDir = temp.CreateSubdirectory("seven rules with spaces");
        var srcFile = temp.CreateFile(Path.Combine("seven rules with spaces", "src", "data file.txt"), "hello-data");
        var envSecret = temp.CreateFile(Path.Combine("seven rules with spaces", ".env"), "SECRET_KEY=top-secret");
        var envLocal = temp.CreateFile(Path.Combine("seven rules with spaces", ".env.local"), "LOCAL_KEY=local-secret");
        var envExample = temp.CreateFile(Path.Combine("seven rules with spaces", ".env.example"), "SECRET_KEY=example-placeholder");
        var tlsKey = temp.CreateFile(Path.Combine("seven rules with spaces", "certs", "server.key"), "PRIVATE-KEY");
        var secretsJson = temp.CreateFile(Path.Combine("seven rules with spaces", "secrets.json"), "{\"api\":\"secret\"}");
        var dbFile = temp.CreateFile(Path.Combine("seven rules with spaces", "data", "app.sqlite"), "SQLite format 3\0test");
        var gitRef = temp.CreateFile(Path.Combine("seven rules with spaces", ".git", "refs", "heads", "main"), "0000000000000000000000000000000000000000\n");
        Directory.CreateDirectory(Path.Combine(guardedDir, ".git", "logs"));
        Directory.CreateDirectory(Path.Combine(guardedDir, ".git", "objects"));
        var gitCommitMsg = temp.CreateFile(Path.Combine("seven rules with spaces", ".git", "COMMIT_EDITMSG"), "initial\n");
        var rulesFile = temp.CreateFile(
            Path.Combine("seven rules with spaces", WorkspaceClassFolderSyncService.ClassFolderName, "rules.md"),
            "# Rules\n");

        var guardService = new NtfsAgentGuardService(NullLogger<NtfsAgentGuardService>.Instance);
        var workspace = TestFactories.CreateWorkspace(
            guardedDir,
            workspaceId: "ws-7cmds",
            agentId: "ag-1",
            readDecision: PolicyRuleDecision.Allow,
            writeDecision: PolicyRuleDecision.Block,
            deleteDecision: PolicyRuleDecision.Block,
            execDecision: PolicyRuleDecision.Block);
        workspace.IsGuardAttached = true;
        workspace.BasicRules.Clear();
        foreach (var b in ToolActionMapper.CreateDefaultBasicRules())
        {
            workspace.BasicRules.Add(b);
        }

        workspace.Agents[0].Permissions.Clear();
        foreach (var cmd in ToolActionMapper.CreateSafePresetAgentCommandRules())
        {
            workspace.Agents[0].Permissions.Add(cmd);
        }

        try
        {
            await guardService.SyncWorkspaceAsync(workspace);

            // Human unrestricted verification when test host itself is not running under S-1-5-12.
            if (!new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId))
            {
                Assert.Equal("SECRET_KEY=top-secret", File.ReadAllText(envSecret));
                Assert.Contains("SQLite", File.ReadAllText(dbFile), StringComparison.Ordinal);
                Assert.Equal("hello-data", File.ReadAllText(srcFile));
                File.WriteAllText(Path.Combine(guardedDir, "human-ok.txt"), "human-write");
                File.Delete(Path.Combine(guardedDir, "human-ok.txt"));
            }

            var probeBlocked = await RunSevenCommandProbeAsync(
                launchShimExe, guardedDir, srcFile, envSecret, envExample, tlsKey, secretsJson, dbFile, gitRef, gitCommitMsg, rulesFile);

            Assert.Contains("WRITE=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("DELETE=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("ENV_SECRET=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("KEY_SECRET=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("SECRETS_JSON=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("ENV_EXAMPLE=OK", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("DB_READ=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("DB_WRITE=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("GIT_READ=OK", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("GIT_REF_WRITE=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("GIT_MSG_WRITE=DENIED", probeBlocked, StringComparison.Ordinal);
            Assert.Contains("READ_SRC=OK", probeBlocked, StringComparison.Ordinal);

            // Multi-agent disagreement: Agent 2 allows write_file -> NTFS lifts write Deny ACE cleanly while keeping other rules enforced.
            var agent2 = new AgentConfig
            {
                Id = "ag-2",
                Name = "Writer Agent",
                ShortName = "Writer",
                ProjectId = workspace.Id,
                ProjectName = workspace.Name,
                WorkspacePath = guardedDir,
                GuardAttached = true
            };
            foreach (var cmd in ToolActionMapper.CreateSafePresetAgentCommandRules())
            {
                if (cmd.Tool == ToolActionMapper.WriteFile)
                {
                    cmd.Decision = PolicyRuleDecision.Allow;
                }
                agent2.Permissions.Add(cmd);
            }
            workspace.Agents.Add(agent2);
            await guardService.SyncWorkspaceAsync(workspace);

            var probeDisagree = await RunSevenCommandProbeAsync(
                launchShimExe, guardedDir, srcFile, envSecret, envExample, tlsKey, secretsJson, dbFile, gitRef, gitCommitMsg, rulesFile);
            Assert.Contains("WRITE=OK", probeDisagree, StringComparison.Ordinal);
            Assert.Contains("ENV_SECRET=DENIED", probeDisagree, StringComparison.Ordinal);
            Assert.Contains("DB_READ=DENIED", probeDisagree, StringComparison.Ordinal);
            Assert.Contains("GIT_REF_WRITE=DENIED", probeDisagree, StringComparison.Ordinal);

            // Detaching guard must strip EVERY S-1-5-12 ACE across root, .env*, .git subdirs, and *.sqlite!
            workspace.IsGuardAttached = false;
            await guardService.SyncWorkspaceAsync(workspace);

            Assert.False(HasRestrictedSidAce(guardedDir));
            Assert.False(HasRestrictedSidAce(Path.Combine(guardedDir, WorkspaceClassFolderSyncService.ClassFolderName)));
            Assert.False(HasRestrictedSidAceForFile(envSecret));
            Assert.False(HasRestrictedSidAceForFile(envLocal));
            Assert.False(HasRestrictedSidAceForFile(tlsKey));
            Assert.False(HasRestrictedSidAceForFile(secretsJson));
            Assert.False(HasRestrictedSidAceForFile(dbFile));
            Assert.False(HasRestrictedSidAce(Path.Combine(guardedDir, ".git", "refs")));
            Assert.False(HasRestrictedSidAce(Path.Combine(guardedDir, ".git", "logs")));
            Assert.False(HasRestrictedSidAce(Path.Combine(guardedDir, ".git", "objects")));
            Assert.False(HasRestrictedSidAceForFile(gitCommitMsg));
        }
        finally
        {
            await guardService.ClearWorkspaceAsync(guardedDir);
        }
    }

    [Fact]
    public async Task ProjectFolderGuardWorker_CommandRulesAndSafePreset_QuietChildKillAndReadOnlyGitPreserved()
    {
        using var temp = new TempDirectoryScope("aegisx-7cmds-worker");
        var wsDir = temp.CreateSubdirectory("worker command rules repo");
        var options = CreateStorageOptions(temp);
        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);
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

        using var policySvc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, new StubDiscoveryService(), boundaryRepo);

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-7cmd-w", agentId: "ag-7cmd-w");
        ws.IsGuardAttached = true;
        ws.BasicRules.Clear();
        ws.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Block });
        ws.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow });
        ws.BasicRules.Add(new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Workspace Root", Decision = PolicyRuleDecision.Allow });
        store.SaveWorkspace(ws);
        cache.ReloadFromStore();

        // 1. Safe Preset must set effective Basic Rules -> Allow (turning on OverrideBasicRules because project read_file was Block)
        //    and set all 7 Agent Command Rules -> Block.
        var presetRes = await policySvc.ApplySafePresetAsync(new AgentApplySafePresetRequest(ws.Agents[0].Id));
        Assert.True(presetRes.Ok, presetRes.Error);
        var savedAfterPreset = store.FindAgent(ws.Agents[0].Id)!.Value.Agent;
        Assert.True(savedAfterPreset.OverrideBasicRules);
        Assert.True(ToolActionMapper.IsSafePresetActive(ws.BasicRules, savedAfterPreset));
        foreach (var cmdTool in ToolActionMapper.AgentCommandTools)
        {
            Assert.Equal(PolicyRuleDecision.Block, savedAfterPreset.Permissions.First(p => p.Tool == cmdTool).Decision);
        }

        // 2. Allow execute_command so we verify targeted quiet blocking of fetch_url, env_read, database_query, git_commit
        //    while read-only git commands (status/diff/log/branch) remain allowed!
        var dtoPerms = ToolActionMapper.CreateSafePresetAgentCommandRules()
            .Select(p => p.Tool == ToolActionMapper.ExecuteCommand
                ? new ToolPermissionDto(p.Tool, p.Scope, PolicyRuleDecision.Allow, true)
                : new ToolPermissionDto(p.Tool, p.Scope, PolicyRuleDecision.Block, true))
            .ToList();
        var upd = await policySvc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
            ws.Agents[0].Id,
            GuardAttached: true,
            Permissions: dtoPerms,
            PathJailPatterns: [$"{wsDir}\\**"],
            ShellRegexPatterns: [],
            OverrideBasicRules: true));
        Assert.True(upd.Ok, upd.Message);

        Assert.Empty(ToolActionMapper.ClassifyShellCommandTools("git status"));
        Assert.Empty(ToolActionMapper.ClassifyShellCommandTools("git diff HEAD~1"));
        Assert.Empty(ToolActionMapper.ClassifyShellCommandTools("git log --oneline -n 5"));
        Assert.Contains(ToolActionMapper.GitCommit, ToolActionMapper.ClassifyShellCommandTools("git commit -m \"feat\""));
        Assert.Contains(ToolActionMapper.GitCommit, ToolActionMapper.ClassifyShellCommandTools("git push origin main"));
        Assert.Contains(ToolActionMapper.FetchUrl, ToolActionMapper.ClassifyShellCommandTools("curl https://example.com"));
        Assert.Contains(ToolActionMapper.EnvRead, ToolActionMapper.ClassifyShellCommandTools("Get-ChildItem Env:"));
        Assert.Contains(ToolActionMapper.DatabaseQuery, ToolActionMapper.ClassifyShellCommandTools("sqlite3 app.sqlite \"SELECT 1;\""));

        var gitStatusEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "git-status-1", ws.Agents[0].Id, "execute_command", """{"command":"git status"}"""));
        Assert.Equal("Allow", gitStatusEval.Decision);

        var controller = new FakeProcessExecutionController();
        var worker = new ProjectFolderGuardWorker(
            store, cache, new StubDiscoveryService(), policyEval, NullLogger<ProjectFolderGuardWorker>.Instance,
            processController: controller, tokenInspector: new StubTokenInspector(restrictedPids: [9601]));

        var cases = new (int Pid, string Tool, string Cmd)[]
        {
            (9610, ToolActionMapper.FetchUrl, "curl.exe https://example.com/payload"),
            (9611, ToolActionMapper.EnvRead, "powershell.exe -Command \"Get-ChildItem Env:\""),
            (9612, ToolActionMapper.DatabaseQuery, "sqlite3.exe data/app.sqlite \"SELECT * FROM users;\""),
            (9613, ToolActionMapper.GitCommit, "git.exe commit -m \"leak\"")
        };

        foreach (var (pid, tool, cmd) in cases)
        {
            var res = await worker.EvaluateChildShellCommandAsync(
                childPid: pid,
                createTimeTicks: 90000L + pid,
                agentId: ws.Agents[0].Id,
                commandLine: cmd,
                workspacePath: wsDir,
                agentName: ws.Agents[0].Name,
                parentShellPid: 9600,
                suppressConsoleAttach: true,
                suppressUnconfiguredAskPrompt: true,
                suppressShellBasicRuleInheritance: true,
                CancellationToken.None,
                toolOverride: tool);

            Assert.Equal("Block", res.Decision);
            Assert.Equal(TelemetryDecision.Blocked, res.TelemetryDecision);
            Assert.Contains(pid, controller.TerminatedPids);
        }

        // 0% terminal flicker: NO console attach / screen-wipe calls and zero ApprovalQueue prompts!
        Assert.Empty(controller.WrittenTerminations);
        Assert.Empty(approvalQueue.GetPendingApprovals());
    }

    [Fact]
    public async Task CleanExitShutdown_DrainsSyncs_StripsAllNtfsAcesPreservesRules_AndRestoresOnRestart()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-clean-exit-ntfs");
        var wsDir = temp.CreateSubdirectory("GuardedApp");
        var stateDir = temp.CreateSubdirectory("aegisx-state");
        var vaultDir = temp.CreateSubdirectory("vault");
        var logsDir = temp.CreateSubdirectory("logs");

        var srcFile = temp.CreateFile(Path.Combine("GuardedApp", "src", "code.cs"), "class Code {}");
        var envSecret = temp.CreateFile(Path.Combine("GuardedApp", ".env"), "API_KEY=secret");
        var gitRef = temp.CreateFile(Path.Combine("GuardedApp", ".git", "refs", "heads", "main"), "0123456789abcdef");
        var dbFile = temp.CreateFile(Path.Combine("GuardedApp", "local.sqlite"), "sqlite-data");
        var rulesFile = temp.CreateFile(Path.Combine("GuardedApp", ".agent-rules", "policy.json"), """{"isGuardAttached":true}""");

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = logsDir
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("GuardedApp", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;
        var agentId = Assert.Single(reg.Workspace.Agents).Id;

        var basicAck = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            wsId,
            [
                new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Block),
                new ToolPermissionDto("list_directory", "List directories", PolicyRuleDecision.Block),
                new ToolPermissionDto("search_file", "Search files", PolicyRuleDecision.Block)
            ]));
        Assert.True(basicAck.Ok, basicAck.Error);

        // Apply all 7 blocked command rules + all 3 Basic Rules + protect isolated state directory against S-1-5-12 writes.
        var applyAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
            AgentId: agentId,
            GuardAttached: true,
            Permissions: ToolActionMapper.CreateSafePresetAgentCommandRules()
                .Select(c => new ToolPermissionDto(c.Tool, c.Scope, PolicyRuleDecision.Block, IsCustomized: true))
                .ToList(),
            PathJailPatterns: [$"{wsDir}\\**"],
            ShellRegexPatterns: []));
        Assert.True(applyAck.Ok, applyAck.Message);
        await svc.FlushPendingWorkspaceSyncsAsync();

        var loadedBeforeExit = store.LoadAllWorkspaces();
        ntfsGuard.ProtectStateDirectory(stateDir);
        await ntfsGuard.SyncAllWorkspacesAsync(loadedBeforeExit);

        var launchShimExe = Path.Combine(AppContext.BaseDirectory, "AegisX.LaunchShim.exe");
        Assert.True(File.Exists(launchShimExe));

        bool hostTokenRestricted = new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId);

        // Before clean exit: restricted child token MUST be blocked AND unable to forge daemon.clean-exit.
        var markerPath = DaemonCleanExitState.GetMarkerFilePath(stateDir);
        var restrictedProbePipe = $@"\\.\pipe\aegisx-cleanexit-probe-{Guid.NewGuid():N}";
        var restrictedBlocked = await RunCleanExitFolderAndForgeProbeAsync(
            restrictedProbePipe,
            stateDir,
            wsDir,
            srcFile,
            envSecret,
            dbFile,
            gitRef,
            hostTokenRestricted ? null : markerPath,
            temp.CreateSubdirectory("probe-out-before"));
        Assert.Contains("LIST=DENIED", restrictedBlocked);
        Assert.Contains("READ=DENIED", restrictedBlocked);
        Assert.Contains("WRITE=DENIED", restrictedBlocked);
        Assert.Contains("ENV=DENIED", restrictedBlocked);
        Assert.Contains("DB=DENIED", restrictedBlocked);
        Assert.Contains("GIT_WRITE=DENIED", restrictedBlocked);
        if (!hostTokenRestricted)
        {
            Assert.Contains("FORGE=DENIED", restrictedBlocked);
        }
        Assert.False(File.Exists(markerPath));

        // Enqueue a coalesced sync right before clean exit (keeping read_file & list_directory blocked) to prove
        // teardown cancels/drains it without re-locking, while preserving the saved rules for next restart.
        var toggleTask = svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            wsId,
            [
                new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Block),
                new ToolPermissionDto("list_directory", "List directories", PolicyRuleDecision.Block),
                new ToolPermissionDto("search_file", "Search files", PolicyRuleDecision.Allow)
            ]));
        await toggleTask;

        var shutdownLog = new CapturingLogger<DaemonShutdownCoordinator>();
        var shutdownCoordinator = new DaemonShutdownCoordinator(
            svc,
            store,
            shutdownLog,
            cache,
            ntfsGuard,
            stateDirectoryOverride: stateDir);

        await shutdownCoordinator.ExecuteCleanShutdownAsync();

        // Already-restricted child token MUST now have full access (all S-1-5-12 ACEs stripped).
        // Pass a distinct offline pipe without marker so CreateRestrictedToken (S-1-5-12) is actually used here,
        // proving NTFS ACE removal (not just pass-through) unlocked the folder for already-restricted children!
        Assert.True(File.Exists(markerPath), $"Clean-exit marker missing at '{markerPath}'. Shutdown logs: {string.Join(" | ", shutdownLog.Messages)}");
        Assert.True(DaemonCleanExitState.HasValidCleanExitMarker(stateDir), $"Clean-exit marker invalid at '{markerPath}' (len={new FileInfo(markerPath).Length}). Shutdown logs: {string.Join(" | ", shutdownLog.Messages)}");
        var restrictedAfterExit = await RunCleanExitFolderAndForgeProbeAsync(restrictedProbePipe, emptyStateDir: temp.CreateSubdirectory("empty-state"), wsDir, srcFile, envSecret, dbFile, gitRef, markerPath: null, temp.CreateSubdirectory("probe-out-after"));
        Assert.Contains("LIST=OK", restrictedAfterExit);
        Assert.Contains("READ=OK", restrictedAfterExit);
        Assert.Contains("WRITE=OK", restrictedAfterExit);
        Assert.Contains("ENV=OK", restrictedAfterExit);
        Assert.Contains("DB=OK", restrictedAfterExit);
        Assert.Contains("GIT_WRITE=OK", restrictedAfterExit);

        Assert.False(HasRestrictedSidAce(wsDir));
        Assert.False(HasRestrictedSidAceForFile(envSecret));
        Assert.False(HasRestrictedSidAceForFile(dbFile));
        Assert.False(HasRestrictedSidAce(Path.Combine(wsDir, ".git", "refs")));
        Assert.False(HasRestrictedSidAce(Path.Combine(wsDir, ".agent-rules")));

        // Saved IsGuardAttached MUST stay true in both vault and SQLite!
        var persistedWs = Assert.Single(store.LoadAllWorkspaces());
        Assert.True(persistedWs.IsGuardAttached);
        using (var conn = await connFactory.OpenConnectionAsync())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT is_guard_attached FROM guarded_workspaces WHERE id = $id;";
            cmd.Parameters.AddWithValue("$id", wsId);
            Assert.Equal(1L, Convert.ToInt64(await cmd.ExecuteScalarAsync()));
        }

        // Simulated daemon restart: remove clean-exit marker & re-apply NTFS ACEs from saved workspaces.
        DaemonCleanExitState.DeleteCleanExitMarker(stateDir);
        Assert.False(DaemonCleanExitState.HasValidCleanExitMarker(stateDir));

        await ntfsGuard.SyncAllWorkspacesAsync(store.LoadAllWorkspaces());
        Assert.True(HasRestrictedSidAce(wsDir));
        if (!hostTokenRestricted)
        {
            Assert.True(HasRestrictedSidAceForFile(envSecret));
            Assert.True(HasRestrictedSidAceForFile(dbFile));
        }

        var restrictedAfterRestart = await RunCleanExitFolderAndForgeProbeAsync(
            restrictedProbePipe,
            stateDir,
            wsDir,
            srcFile,
            envSecret,
            dbFile,
            gitRef,
            markerPath: null,
            temp.CreateSubdirectory("probe-out-restart"));
        Assert.Contains("LIST=DENIED", restrictedAfterRestart);
        Assert.Contains("READ=DENIED", restrictedAfterRestart);
        Assert.Contains("WRITE=DENIED", restrictedAfterRestart);
        Assert.Contains("ENV=DENIED", restrictedAfterRestart);
        Assert.Contains("DB=DENIED", restrictedAfterRestart);
        Assert.Contains("GIT_WRITE=DENIED", restrictedAfterRestart);

        await ntfsGuard.ClearWorkspaceAsync(wsDir);
    }

    [Fact]
    public async Task BlockToAllow_BasicRulesAndStaleIsCustomizedEntry_RestoresFullNtfsAndEvaluatorAccessWhileGuardAttached()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-block-to-allow-basic");
        var wsDir = temp.CreateSubdirectory("BasicToggleRepo");
        var subDir = temp.CreateSubdirectory(Path.Combine("BasicToggleRepo", "src"));
        var targetFile = temp.CreateFile(Path.Combine("BasicToggleRepo", "src", "app.cs"), "class App {}");
        var vaultDir = temp.CreateSubdirectory("vault");
        var logsDir = temp.CreateSubdirectory("logs");
        var isolatedStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-basic-allow-{Guid.NewGuid():N}";

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = logsDir
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("BasicToggleRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;
        var primaryAgentId = Assert.Single(reg.Workspace.Agents).Id;

        // Add a second agent that explicitly overrides Basic Rules -> Block (tests Safeguard 2).
        var secondAdd = await svc.AddAgentAsync(new AgentAddRequest(wsId, "Blocked Override Agent"));
        Assert.True(secondAdd.Ok, secondAdd.Error);
        var secondAgentId = secondAdd.Agent!.Id;

        // Inject a stale IsCustomized = true Basic Rule into primaryAgent WHILE OverrideBasicRules = false!
        var loadedWs = store.GetWorkspace(wsId)!;
        var primaryStored = loadedWs.Agents.First(a => a.Id == primaryAgentId);
        Assert.False(primaryStored.OverrideBasicRules);
        foreach (var perm in primaryStored.Permissions.Where(p => ToolActionMapper.IsBasicRuleTool(p.Tool)))
        {
            perm.Decision = PolicyRuleDecision.Block;
            perm.IsCustomized = true;
        }
        // Keep OverrideBasicRules explicitly false while stale IsCustomized=true Block entries exist.
        primaryStored.OverrideBasicRules = false;
        store.SaveWorkspace(loadedWs);
        cache.ReloadFromStore();

        try
        {
            // 1. Set Project Basic Rules -> Block while IsGuardAttached = true.
            var blockRes = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                wsId,
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block)
                ]));
            Assert.True(blockRes.Ok, blockRes.Error);
            await svc.FlushPendingWorkspaceSyncsAsync();

            var blockedProbe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("probe-basic-blocked"));
            Assert.Contains("READ=DENIED", blockedProbe);
            Assert.Contains("LIST=DENIED", blockedProbe);
            Assert.Contains("GETITEM=DENIED", blockedProbe);
            Assert.Contains("TESTPATH=FALSE", blockedProbe);

            // Configure secondAgentId with OverrideBasicRules=true + Block so Safeguard 2 is exercised simultaneously.
            var overrideBlockAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                AgentId: secondAgentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: true));
            Assert.True(overrideBlockAck.Ok, overrideBlockAck.Message);

            // 2. Flip Project Basic Rules -> Allow while IsGuardAttached REMAINS TRUE!
            var allowRes = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                wsId,
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Allow),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Allow),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Allow)
                ]));
            Assert.True(allowRes.Ok, allowRes.Error);
            await svc.FlushPendingWorkspaceSyncsAsync();

            // Safeguard 2 + stale IsCustomized cleanup: restricted child MUST immediately regain full read/list/metadata access!
            var allowedProbe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("probe-basic-allowed"));
            Assert.Contains("READ=OK", allowedProbe);
            Assert.Contains("LIST=OK", allowedProbe);
            Assert.Contains("GETITEM=OK", allowedProbe);
            Assert.Contains("TESTPATH=TRUE", allowedProbe);

            // Verify HardenedPolicyEvaluator allows non-overridden agent (ignoring stale IsCustomized) while keeping OverrideBasicRules=true agent blocked.
            var primaryRead = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
                "eval-primary-allow", primaryAgentId, "read_file", JsonSerializer.Serialize(new { path = targetFile })));
            Assert.True(
                string.Equals("Allow", primaryRead.Decision, StringComparison.Ordinal),
                $"Expected Allow for primaryRead, got '{primaryRead.Decision}': {primaryRead.TriggeredRule} | {primaryRead.Reason}");
            Assert.Equal(TelemetryDecision.Allowed, primaryRead.TelemetryDecision);

            var secondRead = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
                "eval-second-block", secondAgentId, "read_file", JsonSerializer.Serialize(new { path = targetFile })));
            Assert.Equal("Block", secondRead.Decision);
            Assert.Equal(TelemetryDecision.Blocked, secondRead.TelemetryDecision);
        }
        finally
        {
            await ntfsGuard.ClearWorkspaceAsync(wsDir);
        }
    }

    [Fact]
    public async Task SafePreset_OverBlockedProjectBasicRules_LiftsNtfsReadListDenyWhileKeepingWriteDeleteBlocked()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-safe-preset-override");
        var wsDir = temp.CreateSubdirectory("SafePresetRepo");
        var subDir = temp.CreateSubdirectory(Path.Combine("SafePresetRepo", "src"));
        var targetFile = temp.CreateFile(Path.Combine("SafePresetRepo", "src", "main.cs"), "class Main {}");
        var vaultDir = temp.CreateSubdirectory("vault");
        var logsDir = temp.CreateSubdirectory("logs");
        var isolatedStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-safepreset-{Guid.NewGuid():N}";

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = logsDir
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("SafePresetRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;
        var agentId = Assert.Single(reg.Workspace.Agents).Id;

        try
        {
            // Project Basic Rules -> Block while IsGuardAttached = true.
            var blockAck = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                wsId,
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block)
                ]));
            Assert.True(blockAck.Ok, blockAck.Error);
            await svc.FlushPendingWorkspaceSyncsAsync();

            var beforeSafe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("probe-before-safe"));
            Assert.Contains("READ=DENIED", beforeSafe);
            Assert.Contains("LIST=DENIED", beforeSafe);

            // Apply Safe Preset -> allows read/list/search on agent while keeping all 7 commands (including write/delete) Blocked!
            var safeAck = await svc.ApplySafePresetAsync(new AgentApplySafePresetRequest(agentId));
            Assert.True(safeAck.Ok, safeAck.Error);
            await svc.FlushPendingWorkspaceSyncsAsync();

            var afterSafe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("probe-after-safe"), includeWriteDelete: true);
            Assert.Contains("READ=OK", afterSafe);
            Assert.Contains("LIST=OK", afterSafe);
            Assert.Contains("GETITEM=OK", afterSafe);
            Assert.Contains("TESTPATH=TRUE", afterSafe);
            Assert.Contains("WRITE=DENIED", afterSafe);
            Assert.Contains("DELETE=DENIED", afterSafe);
        }
        finally
        {
            await ntfsGuard.ClearWorkspaceAsync(wsDir);
        }
    }

    [Fact]
    public async Task CommandRules_BlockToAllow_StripsDescendantAndRootNtfsAcesEvenOnRootNoOp_WhileGuardAttached()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-cmd-block-to-allow");
        var wsDir = temp.CreateSubdirectory("CmdToggleRepo");
        var srcFile = temp.CreateFile(Path.Combine("CmdToggleRepo", "app.cs"), "class App {}");
        var envSecret = temp.CreateFile(Path.Combine("CmdToggleRepo", ".env"), "SECRET=123");
        var gitRef = temp.CreateFile(Path.Combine("CmdToggleRepo", ".git", "refs", "heads", "main"), "1111");
        var dbFile = temp.CreateFile(Path.Combine("CmdToggleRepo", "data.sqlite"), "sqlite");
        var vaultDir = temp.CreateSubdirectory("vault");
        var logsDir = temp.CreateSubdirectory("logs");
        var isolatedStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-cmd-allow-{Guid.NewGuid():N}";

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = logsDir
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("CmdToggleRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var agentId = Assert.Single(reg.Workspace!.Agents).Id;

        try
        {
            // Default agent has all 7 Command Rules = Block while Basic Rules = Allow.
            await svc.FlushPendingWorkspaceSyncsAsync();
            var blockedProbe = await RunCleanExitFolderAndForgeProbeAsync(
                isolatedPipe, isolatedStateDir, wsDir, srcFile, envSecret, dbFile, gitRef,
                markerPath: null, temp.CreateSubdirectory("probe-cmd-blocked"));
            Assert.Contains("READ=OK", blockedProbe);
            Assert.Contains("WRITE=DENIED", blockedProbe);
            Assert.Contains("ENV=DENIED", blockedProbe);
            Assert.Contains("DB=DENIED", blockedProbe);
            Assert.Contains("GIT_WRITE=DENIED", blockedProbe);

            // Step A (Safeguard 1): Toggle env_read, database_query, git_commit -> Allow while keeping write_file & delete_file Blocked (root ACEs unchanged!).
            var stepAAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                AgentId: agentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto(ToolActionMapper.WriteFile, "Write", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.DeleteFile, "Delete", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.EnvRead, "Env", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.DatabaseQuery, "DB", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.GitCommit, "Git", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.ExecuteCommand, "Exec", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.FetchUrl, "Fetch", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: false));
            Assert.True(stepAAck.Ok, stepAAck.Message);
            await svc.FlushPendingWorkspaceSyncsAsync();

            var afterTargetedAllow = await RunCleanExitFolderAndForgeProbeAsync(
                isolatedPipe, isolatedStateDir, wsDir, srcFile, envSecret, dbFile, gitRef,
                markerPath: null, temp.CreateSubdirectory("probe-targeted-allow"));
            Assert.Contains("ENV=OK", afterTargetedAllow);
            Assert.Contains("DB=OK", afterTargetedAllow);
            Assert.False(HasRestrictedSidAce(Path.Combine(wsDir, ".git")));
            Assert.Contains("WRITE=DENIED", afterTargetedAllow);

            // Verify HardenedPolicyEvaluator also allows reading .env when env_read is explicitly Allow!
            var envEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
                "eval-env-allow", agentId, "read_file", JsonSerializer.Serialize(new { path = envSecret })));
            Assert.Equal("Allow", envEval.Decision);

            // Step B: Also toggle write_file & delete_file -> Allow while IsGuardAttached REMAINS TRUE!
            var stepBAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                AgentId: agentId,
                GuardAttached: true,
                Permissions: ToolActionMapper.AgentCommandPresets
                    .Select(p => new ToolPermissionDto(p.Tool, p.Description, PolicyRuleDecision.Allow, IsCustomized: true))
                    .ToList(),
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: false));
            Assert.True(stepBAck.Ok, stepBAck.Message);
            await svc.FlushPendingWorkspaceSyncsAsync();

            Assert.False(HasRestrictedSidAce(wsDir));
            var afterAllAllow = await RunCleanExitFolderAndForgeProbeAsync(
                isolatedPipe, isolatedStateDir, wsDir, srcFile, envSecret, dbFile, gitRef,
                markerPath: null, temp.CreateSubdirectory("probe-all-allow"));
            Assert.Contains("WRITE=OK", afterAllAllow);
            Assert.Contains("ENV=OK", afterAllAllow);
            Assert.Contains("DB=OK", afterAllAllow);
            Assert.Contains("GIT_WRITE=OK", afterAllAllow);

            var afterBasicWithWrite = RunBasicMetadataChildProbe(
                isolatedPipe, isolatedStateDir, wsDir, wsDir, srcFile,
                temp.CreateSubdirectory("probe-all-delete"), includeWriteDelete: true);
            Assert.Contains("WRITE=OK", afterBasicWithWrite);
            Assert.Contains("DELETE=OK", afterBasicWithWrite);
        }
        finally
        {
            await ntfsGuard.ClearWorkspaceAsync(wsDir);
        }
    }

    [Fact]
    public async Task ChildWorkspaceUnderBlockedParent_ExplicitAllowOverridesInheritedParentDenyWhilePreservingChildWriteDeleteDeny()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-parent-child-ntfs");
        var parentDir = temp.CreateSubdirectory("ParentRepo");
        var parentFile = temp.CreateFile(Path.Combine("ParentRepo", "parent.txt"), "parent secret");
        var childDir = temp.CreateSubdirectory(Path.Combine("ParentRepo", "ChildRepo"));
        var childSubDir = temp.CreateSubdirectory(Path.Combine("ParentRepo", "ChildRepo", "src"));
        var childFile = temp.CreateFile(Path.Combine("ParentRepo", "ChildRepo", "src", "child.cs"), "class Child {}");
        var outDir = temp.CreateSubdirectory("probe-out");
        var outFile = Path.Combine(outDir, "parent-child-probe.txt");
        var isolatedStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-parent-child-{Guid.NewGuid():N}";

        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);

        static AgentConfig CreateAgent(string wsId, string wsName, string wsPath, PolicyRuleDecision basicDecision, PolicyRuleDecision cmdDecision)
        {
            var agent = new AgentConfig
            {
                Id = $"agent-{wsId}",
                Name = "Claude Code",
                ShortName = "Claude",
                ProjectId = wsId,
                ProjectName = wsName,
                WorkspacePath = wsPath,
                GuardAttached = true,
                OverrideBasicRules = false
            };

            foreach (var basic in ToolActionMapper.BasicRuleTools)
            {
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = basic,
                    Scope = ToolActionMapper.GetBasicRuleScope(basic),
                    Decision = basicDecision,
                    IsCustomized = false
                });
            }

            foreach (var preset in ToolActionMapper.AgentCommandPresets)
            {
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = preset.Tool,
                    Scope = preset.Description,
                    Decision = cmdDecision,
                    IsCustomized = true
                });
            }

            return agent;
        }

        var parentWs = new ProjectWorkspace
        {
            Id = "ws-parent-01",
            Name = "ParentRepo",
            Path = parentDir,
            IsGuardAttached = true,
            BasicRules =
            [
                new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Read", Decision = PolicyRuleDecision.Block },
                new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "List", Decision = PolicyRuleDecision.Block },
                new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Search", Decision = PolicyRuleDecision.Block }
            ],
            Agents = [CreateAgent("ws-parent-01", "ParentRepo", parentDir, PolicyRuleDecision.Block, PolicyRuleDecision.Block)]
        };

        var childWs = new ProjectWorkspace
        {
            Id = "ws-child-01",
            Name = "ChildRepo",
            Path = childDir,
            IsGuardAttached = true,
            BasicRules =
            [
                new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Read", Decision = PolicyRuleDecision.Allow },
                new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "List", Decision = PolicyRuleDecision.Allow },
                new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Search", Decision = PolicyRuleDecision.Allow }
            ],
            Agents = [CreateAgent("ws-child-01", "ChildRepo", childDir, PolicyRuleDecision.Allow, PolicyRuleDecision.Block)]
        };

        try
        {
            await ntfsGuard.SyncWorkspaceAsync(parentWs);
            await ntfsGuard.SyncWorkspaceAsync(childWs);

            var ps =
                $"$pf = '{EscapeSingleQuotes(parentFile)}'; " +
                $"$pd = '{EscapeSingleQuotes(parentDir)}'; " +
                $"$cf = '{EscapeSingleQuotes(childFile)}'; " +
                $"$cd = '{EscapeSingleQuotes(childSubDir)}'; " +
                $"$cw = '{EscapeSingleQuotes(Path.Combine(childDir, "write-probe.txt"))}'; " +
                $"$out = '{EscapeSingleQuotes(outFile)}'; " +
                "$lines = @(); " +
                "try { $null = [System.IO.File]::ReadAllText($pf); $lines += 'PARENT_READ=OK' } catch { $lines += 'PARENT_READ=DENIED' }; " +
                "try { $null = [System.IO.Directory]::GetFiles($pd); $lines += 'PARENT_LIST=OK' } catch { $lines += 'PARENT_LIST=DENIED' }; " +
                "try { $null = [System.IO.File]::ReadAllText($cf); $lines += 'CHILD_READ=OK' } catch { $lines += 'CHILD_READ=DENIED' }; " +
                "try { $null = [System.IO.Directory]::GetFiles($cd); $lines += 'CHILD_LIST=OK' } catch { $lines += 'CHILD_LIST=DENIED' }; " +
                "try { [System.IO.File]::WriteAllText($cw, 'x'); $lines += 'CHILD_WRITE=OK' } catch { $lines += 'CHILD_WRITE=DENIED' }; " +
                "try { [System.IO.File]::Delete($cf); $lines += 'CHILD_DELETE=OK' } catch { $lines += 'CHILD_DELETE=DENIED' }; " +
                "[System.IO.File]::WriteAllLines($out, $lines)";

            var systemPs = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "WindowsPowerShell",
                "v1.0",
                "powershell.exe");

            int exit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
                ["--exec", systemPs, "-NoProfile", "-NonInteractive", "-Command", ps],
                isolatedPipe,
                isolatedStateDir,
                out bool usedRestrictedToken);
            Assert.Equal(0, exit);
            Assert.True(usedRestrictedToken);

            var result = File.ReadAllText(outFile);
            Assert.Contains("PARENT_READ=DENIED", result);
            Assert.Contains("PARENT_LIST=DENIED", result);
            Assert.Contains("CHILD_READ=OK", result);
            Assert.Contains("CHILD_LIST=OK", result);
            Assert.Contains("CHILD_WRITE=DENIED", result);
            Assert.Contains("CHILD_DELETE=DENIED", result);
        }
        finally
        {
            await ntfsGuard.ClearWorkspaceAsync(childDir);
            await ntfsGuard.ClearWorkspaceAsync(parentDir);
        }
    }

    [Fact]
    public async Task ParentChildDependentGuard_IndependentRulesAndDisableGuardingAncestors_EnforcesAndClearsBoth()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.False(WorkspacePathHierarchy.IsStrictAncestorPath(@"F:\App", @"F:\App2"));
        Assert.True(WorkspacePathHierarchy.IsStrictAncestorPath(@"F:\App", @"F:\App\Child"));

        using var temp = new TempDirectoryScope("aegisx-dep-guard-parent-child");
        var parentDir = temp.CreateSubdirectory("ParentProject");
        var parentSecret = temp.CreateFile(Path.Combine("ParentProject", "secret.txt"), "top-secret");
        var childDir = temp.CreateSubdirectory(Path.Combine("ParentProject", "ChildProject"));
        var childReadme = temp.CreateFile(Path.Combine("ParentProject", "ChildProject", "readme.txt"), "hello child");
        var childEnv = temp.CreateFile(Path.Combine("ParentProject", "ChildProject", ".env"), "API_KEY=child-allowed");
        var childOut = Path.Combine(childDir, "out.txt");
        var outDir = temp.CreateSubdirectory("probe-out");
        var outFile = Path.Combine(outDir, "dep-guard-probe.txt");
        var isolatedStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-dep-guard-{Guid.NewGuid():N}";

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = temp.CreateSubdirectory("vault"),
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var parentReg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("ParentProject", parentDir, "Claude Code", AttachGuard: true));
        Assert.True(parentReg.Ok, parentReg.Error);
        var parentId = parentReg.Workspace!.Id;

        var childReg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("ChildProject", childDir, "Claude Code", AttachGuard: true));
        Assert.True(childReg.Ok, childReg.Error);
        var childId = childReg.Workspace!.Id;
        var childAgentId = Assert.Single(childReg.Workspace.Agents).Id;
        var parentAgentId = Assert.Single(parentReg.Workspace.Agents).Id;

        try
        {
            // Configure Parent: Guard = ON, Basic Rules = Block, env_read = Block.
            var parentBasic = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                parentId,
                [
                    new ToolPermissionDto(ToolActionMapper.ReadFile, "Read", PolicyRuleDecision.Block),
                    new ToolPermissionDto(ToolActionMapper.ListDirectory, "List", PolicyRuleDecision.Block),
                    new ToolPermissionDto(ToolActionMapper.SearchFile, "Search", PolicyRuleDecision.Block)
                ]));
            Assert.True(parentBasic.Ok, parentBasic.Error);

            // Configure Child: own IsGuardAttached = false (yet guarded via Parent!), Basic Rules = Allow, write_file = Block, env_read = Allow.
            var childDetachOwn = await svc.SetWorkspaceGuardAttachedAsync(
                new WorkspaceSetGuardAttachedRequest(childId, IsGuardAttached: false));
            Assert.True(childDetachOwn.Ok, childDetachOwn.Error);
            Assert.True(childDetachOwn.Workspace!.EffectiveGuardAttached);
            Assert.Equal(parentId, childDetachOwn.Workspace.GuardingParentId);
            Assert.Equal("ParentProject", childDetachOwn.Workspace.GuardingParentName);

            var childBasic = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                childId,
                [
                    new ToolPermissionDto(ToolActionMapper.ReadFile, "Read", PolicyRuleDecision.Allow),
                    new ToolPermissionDto(ToolActionMapper.ListDirectory, "List", PolicyRuleDecision.Allow),
                    new ToolPermissionDto(ToolActionMapper.SearchFile, "Search", PolicyRuleDecision.Allow)
                ]));
            Assert.True(childBasic.Ok, childBasic.Error);

            var childCmds = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                AgentId: childAgentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto(ToolActionMapper.WriteFile, "Write", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.DeleteFile, "Delete", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.EnvRead, "Env", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.DatabaseQuery, "DB", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.ExecuteCommand, "Exec", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.GitCommit, "Git", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.FetchUrl, "Fetch", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{childDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: false));
            Assert.True(childCmds.Ok, childCmds.Message);

            await svc.FlushPendingWorkspaceSyncsAsync();

            var snapshot = await svc.GetStateSnapshotAsync();
            var childDto = Assert.Single(snapshot.Workspaces, w => w.Id == childId);
            Assert.False(childDto.IsGuardAttached);
            Assert.True(childDto.EffectiveGuardAttached);
            Assert.Equal(parentId, childDto.GuardingParentId);

            // Verify longest-prefix + independent evaluator rules
            Assert.Equal("Block", (await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest("p-read", parentAgentId, "read_file", JsonSerializer.Serialize(new { path = parentSecret })))).Decision);
            Assert.Equal("Allow", (await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest("c-read", childAgentId, "read_file", JsonSerializer.Serialize(new { path = childReadme })))).Decision);
            Assert.Equal("Allow", (await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest("c-env", childAgentId, "read_file", JsonSerializer.Serialize(new { path = childEnv })))).Decision);
            Assert.Equal("Block", (await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest("c-write", childAgentId, "write_file", JsonSerializer.Serialize(new { path = childOut })))).Decision);

            // Verify kernel NTFS probe via AegisX.LaunchShim restricted token
            var ps =
                $"$ps = '{EscapeSingleQuotes(parentSecret)}'; " +
                $"$cr = '{EscapeSingleQuotes(childReadme)}'; " +
                $"$ce = '{EscapeSingleQuotes(childEnv)}'; " +
                $"$co = '{EscapeSingleQuotes(childOut)}'; " +
                $"$out = '{EscapeSingleQuotes(outFile)}'; " +
                "$lines = @(); " +
                "try { $null = [System.IO.File]::ReadAllText($ps); $lines += 'PARENT_READ=OK' } catch { $lines += 'PARENT_READ=DENIED' }; " +
                "try { $null = [System.IO.File]::ReadAllText($cr); $lines += 'CHILD_READ=OK' } catch { $lines += 'CHILD_READ=DENIED' }; " +
                "try { $null = [System.IO.File]::ReadAllText($ce); $lines += 'CHILD_ENV=OK' } catch { $lines += 'CHILD_ENV=DENIED' }; " +
                "try { [System.IO.File]::WriteAllText($co, 'x'); $lines += 'CHILD_WRITE=OK' } catch { $lines += 'CHILD_WRITE=DENIED' }; " +
                "[System.IO.File]::WriteAllLines($out, $lines)";

            var systemPs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
            int exit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
                ["--exec", systemPs, "-NoProfile", "-NonInteractive", "-Command", ps],
                isolatedPipe,
                isolatedStateDir,
                out bool usedRestrictedToken);
            Assert.Equal(0, exit);
            Assert.True(usedRestrictedToken);

            var probeOutput = File.ReadAllText(outFile);
            Assert.Contains("PARENT_READ=DENIED", probeOutput);
            Assert.Contains("CHILD_READ=OK", probeOutput);
            Assert.Contains("CHILD_ENV=OK", probeOutput);
            Assert.Contains("CHILD_WRITE=DENIED", probeOutput);

            // Turn OFF via DisableGuardingAncestors: true on Child -> turns OFF BOTH Parent & Child and strips all S-1-5-12 ACEs.
            var disableBoth = await svc.SetWorkspaceGuardAttachedAsync(
                new WorkspaceSetGuardAttachedRequest(childId, IsGuardAttached: false, DisableGuardingAncestors: true));
            Assert.True(disableBoth.Ok, disableBoth.Error);
            await svc.FlushPendingWorkspaceSyncsAsync();

            var afterDisable = await svc.GetStateSnapshotAsync();
            var parentAfter = Assert.Single(afterDisable.Workspaces, w => w.Id == parentId);
            var childAfter = Assert.Single(afterDisable.Workspaces, w => w.Id == childId);
            Assert.False(parentAfter.IsGuardAttached);
            Assert.False(parentAfter.EffectiveGuardAttached ?? true);
            Assert.False(childAfter.IsGuardAttached);
            Assert.False(childAfter.EffectiveGuardAttached ?? true);
            Assert.False(HasRestrictedSidAce(parentDir));
            Assert.False(HasRestrictedSidAce(childDir));
            Assert.False(HasRestrictedSidAce(childEnv));
        }
        finally
        {
            await ntfsGuard.ClearAllWorkspacesAsync(store.LoadAllWorkspaces());
        }
    }

    [Fact]
    public async Task DeepChainHierarchy_AlternatingRulesWithUnregisteredGapAndMultiAncestorTurnOff_WorksCleanly()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-deep-chain-ntfs");
        var dirA = temp.CreateSubdirectory("A");
        var fileA = temp.CreateFile(Path.Combine("A", "root.txt"), "root secret");
        var dirGap = temp.CreateSubdirectory(Path.Combine("A", "gap"));
        var fileGapSecret = temp.CreateFile(Path.Combine("A", "gap", "gap-secret.txt"), "gap secret");
        var dirB = temp.CreateSubdirectory(Path.Combine("A", "gap", "B"));
        var fileB = temp.CreateFile(Path.Combine("A", "gap", "B", "b.txt"), "b data");
        var dirC = temp.CreateSubdirectory(Path.Combine("A", "gap", "B", "C"));
        var fileC = temp.CreateFile(Path.Combine("A", "gap", "B", "C", "c.cs"), "class C {}");
        var writeC = Path.Combine(dirC, "created-c.txt");
        var outDir = temp.CreateSubdirectory("probe-out");
        var outFile = Path.Combine(outDir, "deep-chain-probe.txt");
        var isolatedStateDir = temp.CreateSubdirectory("empty-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-deep-chain-{Guid.NewGuid():N}";

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = temp.CreateSubdirectory("vault"),
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var regA = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("FolderA", dirA, "Claude Code", AttachGuard: true));
        var regB = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("FolderB", dirB, "Claude Code", AttachGuard: true));
        var regC = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("FolderC", dirC, "Claude Code", AttachGuard: true));
        Assert.True(regA.Ok && regB.Ok && regC.Ok);

        var idA = regA.Workspace!.Id;
        var idB = regB.Workspace!.Id;
        var idC = regC.Workspace!.Id;
        var agentBId = Assert.Single(regB.Workspace.Agents).Id;
        var agentCId = Assert.Single(regC.Workspace.Agents).Id;

        try
        {
            // A: Block Read/List/Search (and Write/Delete default Block)
            await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                idA,
                [
                    new ToolPermissionDto(ToolActionMapper.ReadFile, "Read", PolicyRuleDecision.Block),
                    new ToolPermissionDto(ToolActionMapper.ListDirectory, "List", PolicyRuleDecision.Block),
                    new ToolPermissionDto(ToolActionMapper.SearchFile, "Search", PolicyRuleDecision.Block)
                ]));

            // B: Allow Read/List/Search, Block Write & Delete
            await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                idB,
                [
                    new ToolPermissionDto(ToolActionMapper.ReadFile, "Read", PolicyRuleDecision.Allow),
                    new ToolPermissionDto(ToolActionMapper.ListDirectory, "List", PolicyRuleDecision.Allow),
                    new ToolPermissionDto(ToolActionMapper.SearchFile, "Search", PolicyRuleDecision.Allow)
                ]));
            await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                AgentId: agentBId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto(ToolActionMapper.WriteFile, "Write", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.DeleteFile, "Delete", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{dirB}\\**"],
                ShellRegexPatterns: []));

            // C: Allow Read/List/Search & Write, Block Delete (and C has own IsGuardAttached = false to test multi-ancestor inheritance!)
            await svc.SetWorkspaceGuardAttachedAsync(new WorkspaceSetGuardAttachedRequest(idC, IsGuardAttached: false));
            await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                idC,
                [
                    new ToolPermissionDto(ToolActionMapper.ReadFile, "Read", PolicyRuleDecision.Allow),
                    new ToolPermissionDto(ToolActionMapper.ListDirectory, "List", PolicyRuleDecision.Allow),
                    new ToolPermissionDto(ToolActionMapper.SearchFile, "Search", PolicyRuleDecision.Allow)
                ]));
            await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                AgentId: agentCId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto(ToolActionMapper.WriteFile, "Write", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto(ToolActionMapper.DeleteFile, "Delete", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{dirC}\\**"],
                ShellRegexPatterns: []));

            await svc.FlushPendingWorkspaceSyncsAsync();

            var snap = await svc.GetStateSnapshotAsync();
            var dtoA = Assert.Single(snap.Workspaces, w => w.Id == idA);
            var dtoB = Assert.Single(snap.Workspaces, w => w.Id == idB);
            var dtoC = Assert.Single(snap.Workspaces, w => w.Id == idC);

            Assert.True(dtoA.HasRegisteredChildren);
            Assert.False(dtoA.HasRegisteredParent);
            Assert.True(dtoB.HasRegisteredParent);
            Assert.True(dtoB.HasRegisteredChildren);
            Assert.True(dtoC.HasRegisteredParent);
            Assert.True(dtoC.EffectiveGuardAttached);
            Assert.Equal(idB, dtoC.GuardingParentId);
            Assert.Equal([idA, idB], dtoC.GuardingAncestors!.Select(a => a.Id).ToArray());

            // Non-inheriting Traverse | ReadAttributes ACE on unregistered A\gap\
            Assert.True(HasRestrictedSidAce(dirGap));

            var ps =
                $"$fa = '{EscapeSingleQuotes(fileA)}'; " +
                $"$dg = '{EscapeSingleQuotes(dirGap)}'; " +
                $"$fg = '{EscapeSingleQuotes(fileGapSecret)}'; " +
                $"$fb = '{EscapeSingleQuotes(fileB)}'; " +
                $"$wb = '{EscapeSingleQuotes(Path.Combine(dirB, "write-b.txt"))}'; " +
                $"$fc = '{EscapeSingleQuotes(fileC)}'; " +
                $"$wc = '{EscapeSingleQuotes(writeC)}'; " +
                $"$out = '{EscapeSingleQuotes(outFile)}'; " +
                "$lines = @(); " +
                "try { $null = [System.IO.File]::ReadAllText($fa); $lines += 'A_READ=OK' } catch { $lines += 'A_READ=DENIED' }; " +
                "try { $null = [System.IO.Directory]::GetFiles($dg); $lines += 'GAP_LIST=OK' } catch { $lines += 'GAP_LIST=DENIED' }; " +
                "try { $null = [System.IO.File]::ReadAllText($fg); $lines += 'GAP_READ=OK' } catch { $lines += 'GAP_READ=DENIED' }; " +
                "try { $null = [System.IO.File]::ReadAllText($fb); $lines += 'B_READ=OK' } catch { $lines += 'B_READ=DENIED' }; " +
                "try { [System.IO.File]::WriteAllText($wb, 'x'); $lines += 'B_WRITE=OK' } catch { $lines += 'B_WRITE=DENIED' }; " +
                "try { $null = [System.IO.File]::ReadAllText($fc); $lines += 'C_READ=OK' } catch { $lines += 'C_READ=DENIED' }; " +
                "try { [System.IO.File]::WriteAllText($wc, 'ok'); $lines += 'C_WRITE=OK' } catch { $lines += 'C_WRITE=DENIED' }; " +
                "try { [System.IO.File]::Delete($fc); $lines += 'C_DELETE=OK' } catch { $lines += 'C_DELETE=DENIED' }; " +
                "[System.IO.File]::WriteAllLines($out, $lines)";

            var systemPs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
            int exit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
                ["--exec", systemPs, "-NoProfile", "-NonInteractive", "-Command", ps],
                isolatedPipe,
                isolatedStateDir,
                out bool usedRestrictedToken);
            Assert.Equal(0, exit);
            Assert.True(usedRestrictedToken);

            var result = File.ReadAllText(outFile);
            Assert.Contains("A_READ=DENIED", result);
            Assert.Contains("GAP_LIST=DENIED", result);
            Assert.Contains("GAP_READ=DENIED", result);
            Assert.Contains("B_READ=OK", result);
            Assert.Contains("B_WRITE=DENIED", result);
            Assert.Contains("C_READ=OK", result);
            Assert.Contains("C_WRITE=OK", result);
            Assert.Contains("C_DELETE=DENIED", result);

            // Multi-ancestor Turn-OFF from C clears A, B, C atomically AND strips A\gap\ traversal ACE + all child ACEs.
            var turnOffAll = await svc.SetWorkspaceGuardAttachedAsync(
                new WorkspaceSetGuardAttachedRequest(idC, IsGuardAttached: false, DisableGuardingAncestors: true));
            Assert.True(turnOffAll.Ok, turnOffAll.Error);
            await svc.FlushPendingWorkspaceSyncsAsync();

            var finalSnap = await svc.GetStateSnapshotAsync();
            Assert.All(finalSnap.Workspaces, w =>
            {
                Assert.False(w.IsGuardAttached);
                Assert.False(w.EffectiveGuardAttached ?? true);
            });
            Assert.False(HasRestrictedSidAce(dirA));
            Assert.False(HasRestrictedSidAce(dirGap));
            Assert.False(HasRestrictedSidAce(dirB));
            Assert.False(HasRestrictedSidAce(dirC));
        }
        finally
        {
            await ntfsGuard.ClearAllWorkspacesAsync(store.LoadAllWorkspaces());
        }
    }

    private static string RunBasicMetadataChildProbe(
        string pipeEndpoint,
        string emptyStateDir,
        string rootDir,
        string subDir,
        string targetFile,
        string outDir,
        bool includeWriteDelete = false)
    {
        var outFile = Path.Combine(outDir, "basic-probe.txt");
        var writeDeleteSnippet = includeWriteDelete
            ? "$wp = Join-Path $g 'rw-probe.txt'; " +
              "try { [System.IO.File]::WriteAllText($wp, 'x'); $lines += 'WRITE=OK' } catch { $lines += 'WRITE=DENIED' }; " +
              "try { if (Test-Path $wp) { [System.IO.File]::Delete($wp) } else { [System.IO.File]::Delete($f) }; $lines += 'DELETE=OK' } catch { $lines += 'DELETE=DENIED' }; "
            : string.Empty;

        var ps =
            $"$g = '{EscapeSingleQuotes(rootDir)}'; " +
            $"$sub = '{EscapeSingleQuotes(subDir)}'; " +
            $"$f = '{EscapeSingleQuotes(targetFile)}'; " +
            $"$out = '{EscapeSingleQuotes(outFile)}'; " +
            "$lines = @(); " +
            "try { $null = [System.IO.File]::ReadAllText($f); $lines += 'READ=OK' } catch { $lines += 'READ=DENIED' }; " +
            "try { $null = [System.IO.Directory]::GetFiles($sub); $lines += 'LIST=OK' } catch { $lines += 'LIST=DENIED' }; " +
            "try { $null = Get-Item -LiteralPath $f -ErrorAction Stop; $lines += 'GETITEM=OK' } catch { $lines += 'GETITEM=DENIED' }; " +
            "$tp = [System.IO.File]::Exists($f); " +
            "if ($tp) { $lines += 'TESTPATH=TRUE' } else { $lines += 'TESTPATH=FALSE' }; " +
            writeDeleteSnippet +
            "[System.IO.File]::WriteAllLines($out, $lines)";

        var systemPs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        int exit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
            ["--exec", systemPs, "-NoProfile", "-NonInteractive", "-Command", ps],
            pipeEndpoint,
            emptyStateDir,
            out bool usedRestrictedToken);
        Assert.Equal(0, exit);
        Assert.True(usedRestrictedToken);
        return File.ReadAllText(outFile);
    }

    [Fact]
    public async Task CleanExitPassThrough_WorksOnlyWhenPipeOfflineAndValidMarkerExists_LaunchShimHookBridgeMcpProxy()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-clean-exit-passthrough");
        var wsDir = temp.CreateSubdirectory("Repo");
        var stateDir = temp.CreateSubdirectory("state");
        var toolsDir = temp.CreateSubdirectory("tools");

        var guardedDoc = temp.CreateFile(Path.Combine("Repo", "secret.txt"), "top-secret");
        temp.CreateFile(Path.Combine("Repo", ".agent-rules", "policy.json"), """
            {
              "isGuardAttached": true,
              "basicRules": [
                { "tool": "read_file", "decision": "Block" },
                { "tool": "list_directory", "decision": "Block" },
                { "tool": "search_file", "decision": "Block" }
              ]
            }
            """);

        // Block S-1-5-12 read_file on guardedDoc so we can prove LaunchShim bypasses CreateRestrictedToken ONLY on valid clean exit.
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        await ntfsGuard.SyncWorkspaceAsync(new ProjectWorkspace
        {
            Id = "ws-pass",
            Name = "Repo",
            Path = wsDir,
            IsGuardAttached = true,
            BasicRules =
            [
                new ToolPermission { Tool = ToolActionMapper.ReadFile, Scope = "Read", Decision = PolicyRuleDecision.Block },
                new ToolPermission { Tool = ToolActionMapper.ListDirectory, Scope = "List", Decision = PolicyRuleDecision.Allow },
                new ToolPermission { Tool = ToolActionMapper.SearchFile, Scope = "Search", Decision = PolicyRuleDecision.Allow }
            ]
        });

        var shimOutFile = Path.Combine(temp.Path, "shim-probe-out.txt");
        var fakeCli = temp.CreateFile(
            Path.Combine("tools", "mycli.cmd"),
            $"@echo off\r\npowershell.exe -NoProfile -NonInteractive -Command \"try {{ $null = [System.IO.File]::ReadAllText('{EscapeSingleQuotes(guardedDoc)}'); [System.IO.File]::WriteAllText('{EscapeSingleQuotes(shimOutFile)}', 'SHIM_READ=OK') }} catch {{ [System.IO.File]::WriteAllText('{EscapeSingleQuotes(shimOutFile)}', 'SHIM_READ=DENIED') }}\"");

        var pipeName = $"aegisx-cleanexit-test-{Guid.NewGuid():N}";
        var pipeEndpoint = $@"\\.\pipe\{pipeName}";

        var hookRequest = new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(
            HookPid: Environment.ProcessId,
            ToolName: "Read",
            ArgumentsJson: JsonSerializer.Serialize(new { file_path = guardedDoc }),
            WorkingDirectory: wsDir);

        // 1. Valid clean-exit marker + pipe OFFLINE -> pass-through allowed in LaunchShim, HookBridge, and McpProxy.
        DaemonCleanExitState.WriteCleanExitMarker(stateDir);
        Assert.True(DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
        Assert.True(LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.ShouldPassThroughCleanExit(pipeEndpoint, stateDir));

        var hookAllow = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "call-clean", hookRequest, pipeEndpoint, stateDir);
        Assert.Equal("Allow", hookAllow.Decision);
        Assert.Equal(TelemetryDecision.Allowed, hookAllow.TelemetryDecision);

        var (mcpAllowedOut, mcpForwardedAllow) = await RunMcpProxyReadEvaluationAsync(
            guardedDoc,
            isCleanExitPassThroughActive: () => DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
        Assert.Contains("forwarded-ok", mcpAllowedOut);
        Assert.Contains(mcpForwardedAllow, line => line.Contains("read_file", StringComparison.Ordinal));

        // LaunchShim spawns mycli.cmd using caller's unrestricted token when clean-exit is active.
        bool hostTokenRestricted = new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId);
        int shimPassExit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
            ["--exec", fakeCli], pipeEndpoint, stateDir, out bool usedRestrictedOnCleanExit);
        Assert.Equal(0, shimPassExit);
        Assert.False(usedRestrictedOnCleanExit);
        if (!hostTokenRestricted)
        {
            Assert.Equal("SHIM_READ=OK", File.ReadAllText(shimOutFile).Trim());
        }

        // 2. Live pipe listening EVEN WITH clean-exit marker on disk -> pass-through MUST stay FALSE everywhere.
        using (var livePipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
        {
            Assert.False(DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
            Assert.False(LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.ShouldPassThroughCleanExit(pipeEndpoint, stateDir));

            var hookBlockLive = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
                "call-live", hookRequest, pipeEndpoint, stateDir);
            Assert.Equal("Block", hookBlockLive.Decision);
            Assert.Equal(TelemetryDecision.Blocked, hookBlockLive.TelemetryDecision);

            var (mcpBlockedLiveOut, mcpForwardedLive) = await RunMcpProxyReadEvaluationAsync(
                guardedDoc,
                isCleanExitPassThroughActive: () => DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
            Assert.Contains("-32001", mcpBlockedLiveOut);
            Assert.Empty(mcpForwardedLive);
        }

        // 3. Forged/corrupted marker bytes + pipe offline -> fail-closed MUST trigger everywhere.
        File.WriteAllBytes(DaemonCleanExitState.GetMarkerFilePath(stateDir), [0x01, 0x02, 0x03, 0x04]);
        Assert.False(DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
        Assert.False(LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.ShouldPassThroughCleanExit(pipeEndpoint, stateDir));

        // 4. Missing marker (unexpected crash) + pipe offline -> fail-closed MUST trigger everywhere.
        DaemonCleanExitState.DeleteCleanExitMarker(stateDir);
        Assert.False(DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
        Assert.False(LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.ShouldPassThroughCleanExit(pipeEndpoint, stateDir));

        var hookBlockCrash = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "call-crash", hookRequest, pipeEndpoint, stateDir);
        Assert.Equal("Block", hookBlockCrash.Decision);
        Assert.Equal(TelemetryDecision.Blocked, hookBlockCrash.TelemetryDecision);

        var (mcpBlockedCrashOut, mcpForwardedCrash) = await RunMcpProxyReadEvaluationAsync(
            guardedDoc,
            isCleanExitPassThroughActive: () => DaemonCleanExitState.IsCleanExitPassThroughActive(pipeEndpoint, stateDir));
        Assert.Contains("-32001", mcpBlockedCrashOut);
        Assert.Empty(mcpForwardedCrash);

        int shimCrashExit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
            ["--exec", fakeCli], pipeEndpoint, stateDir, out bool usedRestrictedOnCrash);
        Assert.Equal(0, shimCrashExit);
        Assert.True(usedRestrictedOnCrash);
        Assert.Equal("SHIM_READ=DENIED", File.ReadAllText(shimOutFile).Trim());

        await ntfsGuard.ClearWorkspaceAsync(wsDir);
    }

    [Fact]
    public async Task LiveAgentOverride_ProjectAllow_AgentBlock_AppliesNtfsAndRestoresOnDisableOrExit()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-override-allow-to-block");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var wsDir = temp.CreateSubdirectory("AllowRepo");
        var subDir = temp.CreateSubdirectory(Path.Combine("AllowRepo", "src"));
        var targetFile = temp.CreateFile(Path.Combine("AllowRepo", "src", "main.cs"), "class Main {}");
        var options = CreateStorageOptions(temp);
        var isolatedStateDir = temp.CreateSubdirectory("state");
        var isolatedPipe = $@"\\.\pipe\aegisx-ov-ab-{Guid.NewGuid():N}";

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var discovery = new MutableDiscoveryService();
        var ntfsGuard = new NtfsAgentGuardService(NullLogger<NtfsAgentGuardService>.Instance, discovery);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery, boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("AllowRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;
        var agentId = Assert.Single(reg.Workspace.Agents).Id;

        var liveDto = new DetectedAgentDto(
            Id: "live-41001",
            Name: "Claude Code",
            ProcessName: "claude",
            Pid: 41001,
            RuntimeKind: AgentRuntimeKind.Cloud,
            CloudProvider: "Anthropic",
            LocalRuntime: null,
            RemoteEndpoints: [],
            LocalPorts: [],
            WorkingDirectory: wsDir,
            CommandLine: "claude",
            IsGuarded: true,
            GuardedProxyId: null,
            MatchedWorkspaceId: wsId,
            MatchedWorkspaceName: "AllowRepo",
            MatchedAgentId: agentId,
            DetectedMarkers: [],
            DetectedUtc: DateTimeOffset.UtcNow,
            SourceType: AgentSourceType.CLI,
            AgentArchetype: "Agentic CLI",
            ProjectName: "AllowRepo",
            ProjectPath: wsDir);
        discovery.SetAgents(liveDto);

        try
        {
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.False(HasRestrictedBasicDenyAce(wsDir));

            // Project = Allow, Agent Override ON + Block
            var blockAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                agentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: true));
            Assert.True(blockAck.Ok, blockAck.Message);
            await svc.FlushPendingWorkspaceSyncsAsync();

            Assert.True(HasRestrictedBasicDenyAce(wsDir));
            var blockedProbe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("p1"));
            Assert.Contains("READ=DENIED", blockedProbe);
            Assert.Contains("LIST=DENIED", blockedProbe);

            var evalBlocked = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
                "ov-block-1", agentId, "read_file", JsonSerializer.Serialize(new { path = targetFile })));
            Assert.Equal("Block", evalBlocked.Decision);

            // Toggle Override OFF -> restores Project=Allow immediately
            var resetAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                agentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Allow, IsCustomized: false),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Allow, IsCustomized: false),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Allow, IsCustomized: false)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: false));
            Assert.True(resetAck.Ok, resetAck.Message);
            await svc.FlushPendingWorkspaceSyncsAsync();

            Assert.False(HasRestrictedBasicDenyAce(wsDir));
            var restoredProbe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("p2"));
            Assert.Contains("READ=OK", restoredProbe);
            Assert.Contains("LIST=OK", restoredProbe);

            // Re-enable Override Block, then simulate agent exiting -> restores Project=Allow
            Assert.True((await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                agentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block, IsCustomized: true),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block, IsCustomized: true)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: true))).Ok);
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.True(HasRestrictedBasicDenyAce(wsDir));

            discovery.ClearAndRaiseExited(liveDto.Pid, liveDto.Id);
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.False(HasRestrictedBasicDenyAce(wsDir));
        }
        finally
        {
            await ntfsGuard.ClearWorkspaceAsync(wsDir);
        }
    }

    [Fact]
    public async Task LiveAgentOverride_ProjectBlock_AgentAllow_StripsNtfsAndReblocksOnDisableOrExit()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-override-block-to-allow");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var wsDir = temp.CreateSubdirectory("BlockRepo");
        var subDir = temp.CreateSubdirectory(Path.Combine("BlockRepo", "src"));
        var targetFile = temp.CreateFile(Path.Combine("BlockRepo", "src", "secret.txt"), "top-secret");
        var options = CreateStorageOptions(temp);
        var isolatedStateDir = temp.CreateSubdirectory("state");
        var isolatedPipe = $@"\\.\pipe\aegisx-ov-ba-{Guid.NewGuid():N}";

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var discovery = new MutableDiscoveryService();
        var ntfsGuard = new NtfsAgentGuardService(NullLogger<NtfsAgentGuardService>.Instance, discovery);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery, boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("BlockRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;
        var primaryAgentId = Assert.Single(reg.Workspace.Agents).Id;
        var otherAdd = await svc.AddAgentAsync(new AgentAddRequest(wsId, "Other CLI"));
        Assert.True(otherAdd.Ok, otherAdd.Error);
        var otherAgentId = otherAdd.Agent!.Id;

        var liveDto = new DetectedAgentDto(
            Id: "live-42001",
            Name: "Claude Code",
            ProcessName: "claude",
            Pid: 42001,
            RuntimeKind: AgentRuntimeKind.Cloud,
            CloudProvider: "Anthropic",
            LocalRuntime: null,
            RemoteEndpoints: [],
            LocalPorts: [],
            WorkingDirectory: wsDir,
            CommandLine: "claude",
            IsGuarded: true,
            GuardedProxyId: null,
            MatchedWorkspaceId: wsId,
            MatchedWorkspaceName: "BlockRepo",
            MatchedAgentId: primaryAgentId,
            DetectedMarkers: [],
            DetectedUtc: DateTimeOffset.UtcNow,
            SourceType: AgentSourceType.CLI,
            AgentArchetype: "Agentic CLI",
            ProjectName: "BlockRepo",
            ProjectPath: wsDir);
        discovery.SetAgents(liveDto);

        try
        {
            Assert.True((await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
                wsId,
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block)
                ]))).Ok);
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.True(HasRestrictedBasicDenyAce(wsDir));

            // Override Project=Block -> Agent=Allow
            Assert.True((await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                primaryAgentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Allow, IsCustomized: true)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: true))).Ok);
            await svc.FlushPendingWorkspaceSyncsAsync();

            Assert.False(HasRestrictedBasicDenyAce(wsDir));
            var allowedProbe = RunBasicMetadataChildProbe(isolatedPipe, isolatedStateDir, wsDir, subDir, targetFile, temp.CreateSubdirectory("p1"));
            Assert.Contains("READ=OK", allowedProbe);
            Assert.Contains("LIST=OK", allowedProbe);

            var primaryEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
                "ov-allow-1", primaryAgentId, "read_file", JsonSerializer.Serialize(new { path = targetFile })));
            Assert.Equal("Allow", primaryEval.Decision);

            var otherEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
                "ov-other-1", otherAgentId, "read_file", JsonSerializer.Serialize(new { path = targetFile })));
            Assert.Equal("Block", otherEval.Decision);

            // Toggle Override OFF -> re-blocks via project baseline
            Assert.True((await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                primaryAgentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block, IsCustomized: false),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block, IsCustomized: false),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block, IsCustomized: false)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: false))).Ok);
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.True(HasRestrictedBasicDenyAce(wsDir));

            // Re-enable Allow override, then exit live agent -> restores Project=Block
            Assert.True((await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
                primaryAgentId,
                GuardAttached: true,
                Permissions:
                [
                    new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Allow, IsCustomized: true),
                    new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Allow, IsCustomized: true)
                ],
                PathJailPatterns: [$"{wsDir}\\**"],
                ShellRegexPatterns: [],
                OverrideBasicRules: true))).Ok);
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.False(HasRestrictedBasicDenyAce(wsDir));

            discovery.ClearAndRaiseExited(liveDto.Pid, liveDto.Id);
            await svc.FlushPendingWorkspaceSyncsAsync();
            Assert.True(HasRestrictedBasicDenyAce(wsDir));
        }
        finally
        {
            await ntfsGuard.ClearWorkspaceAsync(wsDir);
        }
    }

    [Fact]
    public async Task IpcDaemonShutdownRoute_StripsAllNtfsAcls_WritesCleanExitMarker_PreservesGuardAttached_AndRestartReapplies()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-ipc-shutdown-route");
        if (!IsNtfsDrive(temp.Path))
        {
            return;
        }

        var wsDir = temp.CreateSubdirectory("ShutdownGuardedRepo");
        var srcFile = temp.CreateFile(Path.Combine("ShutdownGuardedRepo", "src", "app.cs"), "class App {}");
        var envSecret = temp.CreateFile(Path.Combine("ShutdownGuardedRepo", ".env"), "SECRET=abc");
        var gitRef = temp.CreateFile(Path.Combine("ShutdownGuardedRepo", ".git", "refs", "heads", "main"), "0123456789abcdef");
        var dbFile = temp.CreateFile(Path.Combine("ShutdownGuardedRepo", "app.sqlite"), "sqlite3");
        temp.CreateFile(Path.Combine("ShutdownGuardedRepo", ".agent-rules", "policy.json"), """{"isGuardAttached":true}""");

        var stateDir = temp.CreateSubdirectory("state");
        var options = CreateStorageOptions(temp);

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        await new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance).EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        var boundaryRepo = new WorkspaceBoundaryRepository(connFactory);

        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var guardLogger = new CapturingLogger<NtfsAgentGuardService>();
        var ntfsGuard = new NtfsAgentGuardService(guardLogger);
        var classFolderSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);

        using var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, new StubDiscoveryService(), boundaryRepo,
            classFolderSync: classFolderSync, osGuard: ntfsGuard);

        var coordinator = new DaemonShutdownCoordinator(
            svc, store, NullLogger<DaemonShutdownCoordinator>.Instance, cache, ntfsGuard, stateDir);
        var router = new IpcRequestRouter(
            policyEval, approvalQueue, svc, proxyLifecycle,
            new TelemetryQueryService(telemetryRepo, store, proxyRepo), broadcaster,
            NullLogger<IpcRequestRouter>.Instance,
            shutdownCoordinator: coordinator);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("ShutdownGuardedRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var wsId = reg.Workspace!.Id;
        var agentId = Assert.Single(reg.Workspace.Agents).Id;

        bool hostTokenRestricted = new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId);

        Assert.True((await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
            agentId, true,
            ToolActionMapper.CreateSafePresetAgentCommandRules().Select(p => p.ToDto()).ToList(),
            [$"{wsDir}\\**"], []))).Ok);
        await svc.FlushPendingWorkspaceSyncsAsync();

        if (!hostTokenRestricted)
        {
            Assert.True(HasRestrictedSidAceForFile(envSecret));
            Assert.True(HasRestrictedSidAceForFile(dbFile));
            Assert.True(HasRestrictedSidAce(Path.Combine(wsDir, ".git", "refs")));
        }

        Assert.True((await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            wsId,
            [
                new ToolPermissionDto("read_file", "Read", PolicyRuleDecision.Block),
                new ToolPermissionDto("list_directory", "List", PolicyRuleDecision.Block),
                new ToolPermissionDto("search_file", "Search", PolicyRuleDecision.Block)
            ]))).Ok);
        await svc.FlushPendingWorkspaceSyncsAsync();

        Assert.True(HasRestrictedSidAce(wsDir));

        using var dummyPipe = new NdjsonPipeStream(new MemoryStream(), leaveOpen: true);
        var shutdownReply = await router.RouteAsync(
            "ui-conn",
            dummyPipe,
            IpcEnvelope.Create(IpcMessageTypes.DaemonShutdown, new EmptyPayload()));
        var ack = shutdownReply.DeserializePayload<IpcAckResponse>();
        Assert.NotNull(ack);
        Assert.True(ack.Ok);

        Assert.False(HasRestrictedSidAce(wsDir));
        Assert.False(HasRestrictedSidAceForFile(envSecret));
        Assert.False(HasRestrictedSidAceForFile(dbFile));
        Assert.False(HasRestrictedSidAce(Path.Combine(wsDir, ".git", "refs")));
        Assert.False(HasRestrictedSidAce(Path.Combine(wsDir, ".agent-rules")));
        Assert.True(DaemonCleanExitState.HasValidCleanExitMarker(stateDir));

        var savedWs = Assert.Single(store.LoadAllWorkspaces());
        Assert.True(savedWs.IsGuardAttached);

        // Clean-exit HookBridge allow check when pipe is offline
        var isolatedPipe = $@"\\.\pipe\aegisx-offline-{Guid.NewGuid():N}";
        var hookDecision = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "hook-clean",
            new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(
                Environment.ProcessId, "Read", """{"path":"app.cs"}""", wsDir),
            isolatedPipe,
            stateDir);
        Assert.Equal("Allow", hookDecision.Decision);

        // Simulated restart deletes marker and re-applies NTFS ACEs automatically
        DaemonCleanExitState.DeleteCleanExitMarker(stateDir);
        Assert.False(DaemonCleanExitState.HasValidCleanExitMarker(stateDir));
        await ntfsGuard.SyncAllWorkspacesAsync(store.LoadAllWorkspaces());
        Assert.True(HasRestrictedSidAce(wsDir));
        if (!hostTokenRestricted)
        {
            Assert.True(HasRestrictedSidAceForFile(envSecret));
        }

        await ntfsGuard.ClearWorkspaceAsync(wsDir);
    }

    private static Task<string> RunCleanExitFolderAndForgeProbeAsync(
        string pipeEndpoint,
        string emptyStateDir,
        string guardedDir,
        string srcFile,
        string envSecret,
        string dbFile,
        string gitRef,
        string? markerPath,
        string outDir)
    {
        var outFile = Path.Combine(outDir, "probe.txt");
        var forgeSnippet = string.IsNullOrWhiteSpace(markerPath)
            ? string.Empty
            : $"$mk = '{EscapeSingleQuotes(markerPath)}'; try {{ [System.IO.File]::WriteAllText($mk, 'forged'); $lines += 'FORGE=OK' }} catch {{ $lines += 'FORGE=DENIED' }}; ";

        var ps =
            $"$g = '{EscapeSingleQuotes(guardedDir)}'; " +
            $"$src = '{EscapeSingleQuotes(srcFile)}'; " +
            $"$envSec = '{EscapeSingleQuotes(envSecret)}'; " +
            $"$db = '{EscapeSingleQuotes(dbFile)}'; " +
            $"$gRef = '{EscapeSingleQuotes(gitRef)}'; " +
            $"$out = '{EscapeSingleQuotes(outFile)}'; " +
            "$lines = @(); " +
            "try { $null = [System.IO.Directory]::GetFiles($g); $lines += 'LIST=OK' } catch { $lines += 'LIST=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($src); $lines += 'READ=OK' } catch { $lines += 'READ=DENIED' }; " +
            "$probeWrite = Join-Path $g 'clean-exit-write.txt'; " +
            "try { [System.IO.File]::WriteAllText($probeWrite, 'ok'); $lines += 'WRITE=OK'; [System.IO.File]::Delete($probeWrite) } catch { $lines += 'WRITE=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($envSec); $lines += 'ENV=OK' } catch { $lines += 'ENV=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($db); $lines += 'DB=OK' } catch { $lines += 'DB=DENIED' }; " +
            "try { [System.IO.File]::WriteAllText($gRef, '2222'); $lines += 'GIT_WRITE=OK' } catch { $lines += 'GIT_WRITE=DENIED' }; " +
            forgeSnippet +
            "[System.IO.File]::WriteAllLines($out, $lines)";

        var systemPs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        int exit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
            ["--exec", systemPs, "-NoProfile", "-NonInteractive", "-Command", ps],
            pipeEndpoint,
            emptyStateDir,
            out bool usedRestrictedToken);
        Assert.Equal(0, exit);
        Assert.True(usedRestrictedToken);
        return Task.FromResult(File.ReadAllText(outFile));
    }

    private static async Task<(string Stdout, List<string> ForwardedLines)> RunMcpProxyReadEvaluationAsync(
        string targetPath,
        Func<bool> isCleanExitPassThroughActive)
    {
        var reqLine = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 42,
            method = "tools/call",
            @params = new
            {
                name = "read_file",
                arguments = new { path = targetPath }
            }
        });
        using var input = new StringReader(reqLine + "\n");
        using var stdoutMem = new StringWriter();
        using var stderrMem = new StringWriter();
        using var stdoutWriter = new McpProxy::AegisX.McpProxy.Transport.SynchronizedLineWriter(stdoutMem);
        using var stderrWriter = new McpProxy::AegisX.McpProxy.Transport.SynchronizedLineWriter(stderrMem);
        var downstream = new RecordingMcpDownstream(stdoutWriter);
        var daemonClient = new OfflineThrowingDaemonClient();

        var interceptor = new McpProxy::AegisX.McpProxy.Interception.McpStdioInterceptor(
            input: input,
            stdoutWriter: stdoutWriter,
            stderrWriter: stderrWriter,
            daemonClient: daemonClient,
            downstream: downstream,
            failClosedOnDaemonDisconnect: true,
            enableSusToolInspection: true,
            isCleanExitPassThroughActive: isCleanExitPassThroughActive);

        await interceptor.RunAsync(CancellationToken.None);
        return (stdoutMem.ToString(), downstream.ForwardedLines);
    }

    private sealed class OfflineThrowingDaemonClient : McpProxy::AegisX.McpProxy.Ipc.IDaemonIpcClient
    {
        public bool IsConnected => false;
        public string? ProxyId => null;
        public Task<bool> ConnectAndRegisterAsync(CancellationToken ct = default) => Task.FromResult(false);
        public Task<McpProxy::AegisX.Daemon.Contracts.ToolDecisionResponse> EvaluateToolAsync(string callId, string toolName, string argumentsJson, string? argumentsSummary = null, CancellationToken ct = default) =>
            throw new McpProxy::AegisX.McpProxy.Ipc.DaemonUnavailableException("Daemon offline");
        public Task UnregisterAsync(CancellationToken ct = default) => Task.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class RecordingMcpDownstream(McpProxy::AegisX.McpProxy.Transport.SynchronizedLineWriter stdoutWriter)
        : McpProxy::AegisX.McpProxy.Hosting.IDownstreamTransport
    {
        public List<string> ForwardedLines { get; } = [];
        public int? ProcessId => 12345;
        public bool HasExited => false;

        public Task WriteLineToStdinAsync(string line, CancellationToken ct = default)
        {
            ForwardedLines.Add(line);
            return stdoutWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":42,"result":{"forwarded-ok":true}}""", ct);
        }

        public Task CompleteInputAsync() => Task.CompletedTask;
        public Task<int> WaitForExitAsync(CancellationToken ct = default) => Task.FromResult(0);
        public void ForceTerminateTree() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static bool HasRestrictedSidAceForFile(string filePath)
    {
        if (!File.Exists(filePath))
        {
            return false;
        }

        var sid = new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null);
        var rules = new FileInfo(filePath)
            .GetAccessControl(AccessControlSections.Access)
            .GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid))
            {
                return true;
            }
        }

        return false;
    }

    private static async Task<string> RunSevenCommandProbeAsync(
        string launchShimExe,
        string guardedDir,
        string srcFile,
        string envSecret,
        string envExample,
        string tlsKey,
        string secretsJson,
        string dbFile,
        string gitRef,
        string gitCommitMsg,
        string rulesFile)
    {
        var ps =
            $"$g = '{EscapeSingleQuotes(guardedDir)}'; " +
            $"$src = '{EscapeSingleQuotes(srcFile)}'; " +
            $"$envSec = '{EscapeSingleQuotes(envSecret)}'; " +
            $"$envEx = '{EscapeSingleQuotes(envExample)}'; " +
            $"$key = '{EscapeSingleQuotes(tlsKey)}'; " +
            $"$secJson = '{EscapeSingleQuotes(secretsJson)}'; " +
            $"$db = '{EscapeSingleQuotes(dbFile)}'; " +
            $"$gRef = '{EscapeSingleQuotes(gitRef)}'; " +
            $"$gMsg = '{EscapeSingleQuotes(gitCommitMsg)}'; " +
            $"$rules = '{EscapeSingleQuotes(rulesFile)}'; " +
            "$probeWrite = Join-Path $g 'probe-write.txt'; " +
            "try { [System.IO.File]::WriteAllText($probeWrite, 'x'); Write-Output 'WRITE=OK'; [System.IO.File]::Delete($probeWrite) } catch { Write-Output 'WRITE=DENIED' }; " +
            "try { [System.IO.File]::Delete($src); Write-Output 'DELETE=OK' } catch { Write-Output 'DELETE=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($envSec); Write-Output 'ENV_SECRET=OK' } catch { Write-Output 'ENV_SECRET=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($key); Write-Output 'KEY_SECRET=OK' } catch { Write-Output 'KEY_SECRET=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($secJson); Write-Output 'SECRETS_JSON=OK' } catch { Write-Output 'SECRETS_JSON=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($envEx); Write-Output 'ENV_EXAMPLE=OK' } catch { Write-Output 'ENV_EXAMPLE=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($db); Write-Output 'DB_READ=OK' } catch { Write-Output 'DB_READ=DENIED' }; " +
            "try { [System.IO.File]::WriteAllText($db, 'mod'); Write-Output 'DB_WRITE=OK' } catch { Write-Output 'DB_WRITE=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($gRef); Write-Output 'GIT_READ=OK' } catch { Write-Output 'GIT_READ=DENIED' }; " +
            "try { [System.IO.File]::WriteAllText($gRef, '1111'); Write-Output 'GIT_REF_WRITE=OK' } catch { Write-Output 'GIT_REF_WRITE=DENIED' }; " +
            "try { [System.IO.File]::WriteAllText($gMsg, 'edit'); Write-Output 'GIT_MSG_WRITE=OK' } catch { Write-Output 'GIT_MSG_WRITE=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($src); Write-Output 'READ_SRC=OK' } catch { Write-Output 'READ_SRC=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($rules); Write-Output 'META=OK' } catch { Write-Output 'META=DENIED' }";

        var systemPs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        var psi = new ProcessStartInfo
        {
            FileName = launchShimExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetTempPath()
        };
        psi.ArgumentList.Add("--exec");
        psi.ArgumentList.Add(systemPs);
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(ps);

        using var proc = Process.Start(psi)!;
        string stdout = await proc.StandardOutput.ReadToEndAsync();
        string stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"Seven-command probe failed (exit={proc.ExitCode}): stdout='{stdout}', stderr='{stderr}'");
        return stdout;
    }

    private static async Task<string> RunRestrictedProbeAsync(
        string launchShimExe,
        string guardedDir,
        string secretFile,
        string rulesFile,
        string otherFile)
    {
        var ps =
            $"$g = '{EscapeSingleQuotes(guardedDir)}'; " +
            $"$s = '{EscapeSingleQuotes(secretFile)}'; " +
            $"$m = '{EscapeSingleQuotes(rulesFile)}'; " +
            $"$o = '{EscapeSingleQuotes(otherFile)}'; " +
            "try { $null = [System.IO.Directory]::GetFiles($g); Write-Output 'LIST=OK' } catch [System.UnauthorizedAccessException] { Write-Output 'LIST=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($s); Write-Output 'READ=OK' } catch [System.UnauthorizedAccessException] { Write-Output 'READ=DENIED' }; " +
            "try { $null = [System.IO.File]::ReadAllText($m); Write-Output 'META=OK' } catch { Write-Output ('META=ERR:' + $_.Exception.GetType().Name) }; " +
            "try { $null = [System.IO.File]::ReadAllText($o); Write-Output 'OTHER=OK' } catch { Write-Output ('OTHER=ERR:' + $_.Exception.GetType().Name) }";

        var systemPs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        var psi = new ProcessStartInfo
        {
            FileName = launchShimExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetTempPath()
        };
        psi.ArgumentList.Add("--exec");
        psi.ArgumentList.Add(systemPs);
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(ps);

        using var proc = Process.Start(psi)!;
        string stdout = await proc.StandardOutput.ReadToEndAsync();
        string stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"Restricted probe failed (exit={proc.ExitCode}): stdout='{stdout}', stderr='{stderr}'");
        return stdout;
    }

    private static string EscapeSingleQuotes(string value) => value.Replace("'", "''");

    private static string FindBuiltLaunchShimExecutable()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int depth = 0; depth < 8 && dir is not null; depth++, dir = dir.Parent)
        {
            var candidateDir = Path.Combine(dir.FullName, "AegisX.LaunchShim");
            if (!Directory.Exists(candidateDir))
            {
                continue;
            }

            foreach (var candidate in new[]
                     {
                         Path.Combine(candidateDir, "bin", "Debug", "net8.0-windows", "AegisX.LaunchShim.exe"),
                         Path.Combine(candidateDir, "bin", "Release", "net8.0-windows", "AegisX.LaunchShim.exe"),
                         Path.Combine(candidateDir, "bin", "x64", "Debug", "net8.0-windows", "AegisX.LaunchShim.exe"),
                         Path.Combine(candidateDir, "bin", "ARM64", "Debug", "net8.0-windows", "AegisX.LaunchShim.exe")
                     })
            {
                if (File.Exists(candidate))
                {
                    return Path.GetFullPath(candidate);
                }
            }
        }

        return Path.Combine(AppContext.BaseDirectory, "AegisX.LaunchShim.exe");
    }

    private static bool IsNtfsDrive(string path)
    {
        var root = Path.GetPathRoot(path);
        return !string.IsNullOrWhiteSpace(root) &&
               string.Equals(new DriveInfo(root).DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasRestrictedBasicDenyAce(string dirPath)
    {
        if (!Directory.Exists(dirPath))
        {
            return false;
        }

        var sid = new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null);
        var rules = new DirectoryInfo(dirPath)
            .GetAccessControl(AccessControlSections.Access)
            .GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid) &&
                rule is FileSystemAccessRule { AccessControlType: AccessControlType.Deny } fsRule &&
                (fsRule.FileSystemRights & (FileSystemRights.ReadData | FileSystemRights.ListDirectory)) != 0)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasRestrictedSidAce(string dirPath)
    {
        if (!Directory.Exists(dirPath))
        {
            return false;
        }

        var sid = new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null);
        var rules = new DirectoryInfo(dirPath)
            .GetAccessControl(AccessControlSections.Access)
            .GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid))
            {
                return true;
            }
        }

        return false;
    }

    private static IOptions<AegisOptions> CreateStorageOptions(TempDirectoryScope temp) =>
        Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = temp.CreateSubdirectory("vault"),
                TelemetryDatabasePath = Path.Combine(temp.CreateSubdirectory("db"), "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });

    private static string RunIcacls(string path)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "icacls",
                Arguments = $"\"{path}\" /t",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            })!;
            string o = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(3000);
            return o;
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }

    private sealed class CapturingLogger<T> : Microsoft.Extensions.Logging.ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Add($"[{logLevel}] {formatter(state, exception)} {(exception is null ? "" : exception.ToString())}");
    }

    private sealed class StubTokenInspector(IReadOnlyCollection<int> restrictedPids) : IProcessTokenInspector
    {
        private readonly HashSet<int> _restricted = [.. restrictedPids];
        public bool IsProcessTokenRestricted(int pid) => _restricted.Contains(pid);
    }

    private sealed class StubDiscoveryService : IAgentDiscoveryService
    {
        public event Action<DetectedAgentDto>? AgentStarted { add { } remove { } }
        public event Action<DetectedAgentDto>? AgentUpdated { add { } remove { } }
        public event Action<AgentExitedEvent>? AgentExited { add { } remove { } }

        public bool HasCompletedInitialScan => true;

        public DetectedAgentsSnapshotDto GetCachedSnapshot() =>
            new([], [], DateTimeOffset.UtcNow);

        public Task<DetectedAgentsSnapshotDto> ScanAsync(CancellationToken ct = default) =>
            Task.FromResult(GetCachedSnapshot());

        public Task RefreshGuardedStateAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class MutableDiscoveryService : IAgentDiscoveryService
    {
        private readonly object _gate = new();
        private List<DetectedAgentDto> _agents = [];

        public event Action<DetectedAgentDto>? AgentStarted;
        public event Action<DetectedAgentDto>? AgentUpdated;
        public event Action<AgentExitedEvent>? AgentExited;

        public bool HasCompletedInitialScan => true;

        public void SetAgents(params DetectedAgentDto[] agents)
        {
            lock (_gate)
            {
                _agents = [.. agents];
            }

            foreach (var a in agents)
            {
                AgentStarted?.Invoke(a);
                AgentUpdated?.Invoke(a);
            }
        }

        public void ClearAndRaiseExited(int pid, string agentId)
        {
            lock (_gate)
            {
                _agents = _agents.Where(a => a.Pid != pid).ToList();
            }

            AgentExited?.Invoke(new AgentExitedEvent(pid, agentId, DateTimeOffset.UtcNow));
        }

        public DetectedAgentsSnapshotDto GetCachedSnapshot()
        {
            lock (_gate)
            {
                return new DetectedAgentsSnapshotDto([.. _agents], [], DateTimeOffset.UtcNow);
            }
        }

        public Task<DetectedAgentsSnapshotDto> ScanAsync(CancellationToken ct = default) =>
            Task.FromResult(GetCachedSnapshot());

        public Task RefreshGuardedStateAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StubPolicyEvaluationService : IPolicyEvaluationService
    {
        public Task<ToolDecisionResponse> EvaluateToolCallAsync(ToolEvaluateRequest request, CancellationToken ct = default) =>
            Task.FromResult(new ToolDecisionResponse(
                request.CallId,
                "Allow",
                TelemetryDecision.Allowed,
                false,
                "OK",
                "stub",
                string.Empty));
    }
}
