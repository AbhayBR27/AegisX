extern alias LaunchShim;

using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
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
            Assert.Contains("META=OK", probeBothBlocked, StringComparison.Ordinal);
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

        using var proc = Process.Start(psi)!;
        string stdout = await proc.StandardOutput.ReadToEndAsync();
        string stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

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
