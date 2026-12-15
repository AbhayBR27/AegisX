using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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

public sealed class Phase3ControlPlaneTests
{
    [DllImport("kernel32.dll", EntryPoint = "GetShortPathNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string lpszLongPath, [Out] char[] lpszShortPath, uint cchBuffer);

    [Fact]
    public void HardenedPolicyEvaluator_KernelHandleResolution_BlocksDos83SecretAlias()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-dos83");
        var wsDir = temp.CreateSubdirectory("workspace");
        var secretLongPath = temp.CreateFile(Path.Combine("workspace", "my_super_secret.env"), "SECRET=1");

        var buffer = new char[512];
        uint len = GetShortPathNameW(secretLongPath, buffer, (uint)buffer.Length);
        var shortOrSamePath = len > 0 ? new string(buffer, 0, (int)len) : secretLongPath;

        var evaluator = new HardenedPolicyEvaluator(
            Options.Create(new AegisOptions()),
            NullLogger<HardenedPolicyEvaluator>.Instance);
        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-dos83", agentId: "ag-dos83");
        var agent = ws.Agents[0];

        var outcome = evaluator.Evaluate(ws, agent, "read_file", JsonSerializer.Serialize(new { path = shortOrSamePath }), null);
        Assert.Equal(TelemetryDecision.Blocked, outcome.Decision);

        // Also ensure direct kernel handle helper resolves canonical long filename cleanly.
        var resolved = HardenedPolicyEvaluator.ResolveFinalPathByKernelHandle(shortOrSamePath);
        Assert.NotNull(resolved);
        Assert.EndsWith("my_super_secret.env", resolved!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WorkspacePolicyService_AutoGuardAndMcpConfig_ProvisionsBasicRulesAndClassFolder()
    {
        using var temp = new TempDirectoryScope("aegisx-autogd-basic");
        var wsDir = temp.CreateSubdirectory("SampleProject");
        temp.CreateSubdirectory(Path.Combine("SampleProject", ".git"));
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
        var bootstrapper = new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var classSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);
        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, classFolderSync: classSync);

        var mutation = await svc.AutoGuardWorkspaceAsync(new WorkspaceAutoGuardRequest(
            WorkspacePath: wsDir,
            InitialAgentName: "Claude Code"));

        Assert.True(mutation.Ok);
        Assert.NotNull(mutation.Workspace);
        Assert.True(mutation.Workspace!.IsGuardAttached);
        Assert.NotNull(mutation.McpConfig);
        Assert.NotNull(mutation.Workspace.BasicRules);
        Assert.Equal(3, mutation.Workspace.BasicRules!.Count);
        Assert.All(mutation.Workspace.BasicRules, r => Assert.Equal(PolicyRuleDecision.Allow, r.Decision));

        var agent = Assert.Single(mutation.Workspace.Agents);
        Assert.Equal("Claude Code", agent.Name);
        Assert.Equal(PolicyRuleDecision.Allow, agent.Permissions.Single(p => p.Tool == "read_file").Decision);
        Assert.Equal(PolicyRuleDecision.Allow, agent.Permissions.Single(p => p.Tool == "list_directory").Decision);
        Assert.Equal(PolicyRuleDecision.Allow, agent.Permissions.Single(p => p.Tool == "search_file").Decision);
        Assert.True(File.Exists(Path.Combine(wsDir, ".agent-rules", "rules.md")));
        Assert.True(File.Exists(Path.Combine(wsDir, ".agent-rules", "policy.json")));

        using var snippetDoc = JsonDocument.Parse(mutation.McpConfig!.ConfigJson);
        var servers = snippetDoc.RootElement.GetProperty("mcpServers");
        var server = servers.EnumerateObject().Single().Value;
        Assert.Equal("AegisX.McpProxy.exe", server.GetProperty("command").GetString());
        var args = server.GetProperty("args").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains(agent.Id, args);
        Assert.Contains(wsDir, args);
    }

    [Fact]
    public async Task AgentDiscoveryService_ClassifiesCloudLocalHybridGuardedAndFootprints()
    {
        using var temp = new TempDirectoryScope("aegisx-discovery");
        var projectDir = temp.CreateSubdirectory("MyGeminiApp");
        temp.CreateSubdirectory(Path.Combine("MyGeminiApp", ".gemini"));
        temp.CreateFile(Path.Combine("MyGeminiApp", "AGENTS.md"), "# Rules");
        temp.CreateFile(Path.Combine("MyGeminiApp", "package.json"), "{\"dependencies\":{\"@google/genai\":\"^1.0.0\"}}");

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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var grokIp = IPAddress.Parse("104.18.1.1");
        var ollamaIp = IPAddress.Loopback;
        var openAiIp = IPAddress.Parse("104.18.2.2");

        var proxies = new List<ActiveProxyRecord>
        {
            new("proxy-1", "ag-guarded", "ws-1", 4001, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow)
        };

        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            new(4001, "claude", $"claude --workspace \"{projectDir}\"", null),
            new(4002, "python", $"python agent.py \"{projectDir}\"", null),
            new(4003, "ollama", "ollama serve", null),
            new(4004, "hermes", "hermes --run", null),
            new(4005, "svchost", null, null) // Unrelated OS process ignored safely
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(4002, 5, IPAddress.Parse("192.168.1.10"), 51234, grokIp, 443),
            new(4003, 2, ollamaIp, 11434, IPAddress.Any, 0),
            new(4004, 5, IPAddress.Parse("192.168.1.10"), 51235, openAiIp, 443),
            new(4004, 2, IPAddress.Loopback, 1234, IPAddress.Any, 0)
        };

        var remoteHosts = new Dictionary<IPAddress, string>
        {
            [grokIp] = "api.x.ai",
            [openAiIp] = "api.openai.com"
        };

        var snapshot = discovery.AnalyzeSystemState(
            proxies,
            Array.Empty<ProjectWorkspace>(),
            processes,
            sockets,
            remoteHosts,
            DateTimeOffset.UtcNow);

        var guardedClaude = Assert.Single(snapshot.Agents, a => a.Pid == 4001);
        Assert.True(guardedClaude.IsGuarded);
        Assert.Equal("proxy-1", guardedClaude.GuardedProxyId);

        var cloudPython = Assert.Single(snapshot.Agents, a => a.Pid == 4002);
        Assert.False(cloudPython.IsGuarded);
        Assert.Equal(AgentRuntimeKind.Cloud, cloudPython.RuntimeKind);
        Assert.Equal("xAI / Grok", cloudPython.CloudProvider);

        var localOllama = Assert.Single(snapshot.Agents, a => a.Pid == 4003);
        Assert.Equal(AgentRuntimeKind.Local, localOllama.RuntimeKind);
        Assert.Contains(11434, localOllama.LocalPorts);

        var hybridHermes = Assert.Single(snapshot.Agents, a => a.Pid == 4004);
        Assert.Equal(AgentRuntimeKind.Hybrid, hybridHermes.RuntimeKind);
        Assert.Equal("OpenAI", hybridHermes.CloudProvider);
        Assert.Contains(1234, hybridHermes.LocalPorts);

        var suggestion = Assert.Single(snapshot.WorkspaceSuggestions);
        Assert.Equal(projectDir, suggestion.Path);
        Assert.False(suggestion.IsAlreadyRegistered);
        Assert.Contains(".gemini", suggestion.Markers);
        Assert.Contains("AGENTS.md", suggestion.Markers);
        Assert.Contains("package.json:@google/genai", suggestion.Markers);
    }

    [Fact]
    public async Task IpcRequestRouter_HandlesDiscoveryAndAutoGuardRoutes()
    {
        using var temp = new TempDirectoryScope("aegisx-router-p3");
        var wsDir = temp.CreateSubdirectory("AutoProject");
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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options, NullLogger<PolicyEvaluationService>.Instance, cache);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var workspacePolicy = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery);
        var telemetryQuery = new TelemetryQueryService(telemetryRepo, store, proxyRepo);

        var router = new IpcRequestRouter(
            policyEval, approvalQueue, workspacePolicy, proxyLifecycle, telemetryQuery, broadcaster,
            NullLogger<IpcRequestRouter>.Instance, discovery);

        await using var pipe = new NdjsonPipeStream(new MemoryStream(), leaveOpen: true);

        var autoGuardReq = IpcEnvelope.Create(
            IpcMessageTypes.WorkspaceAutoGuard,
            new WorkspaceAutoGuardRequest(wsDir),
            id: "req-ag");
        var autoGuardReply = await router.RouteAsync("c1", pipe, autoGuardReq);
        Assert.Equal("req-ag", autoGuardReply.Id);
        Assert.Equal(IpcMessageTypes.WorkspaceRegistered, autoGuardReply.Type);
        var guardResp = autoGuardReply.DeserializePayload<WorkspaceMutationResponse>();
        Assert.True(guardResp?.Ok);

        var listReq = IpcEnvelope.Create(IpcMessageTypes.AgentsListDetected, new EmptyPayload(), id: "req-list");
        var listReply = await router.RouteAsync("c1", pipe, listReq);
        Assert.Equal("req-list", listReply.Id);
        Assert.Equal(IpcMessageTypes.DetectedAgentsList, listReply.Type);
        Assert.NotNull(listReply.DeserializePayload<DetectedAgentsSnapshotDto>());
    }

    [Fact]
    public async Task RegisterWorkspace_CanonicalizesPathAndSurvivesResaveAndDaemonRestart_WithoutIntegrityFailure()
    {
        using var temp = new TempDirectoryScope("aegisx-reg-integrity");
        var wsDir = temp.CreateSubdirectory("BillingWorker");
        var nonCanonicalInputPath = wsDir + Path.DirectorySeparatorChar + "." + Path.DirectorySeparatorChar;
        var vaultDir = temp.CreateSubdirectory("vault");

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        var bootstrapper = new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);

        string registeredWsId;
        string registeredAgentId;
        using (var store = new WorkspaceGuardrailStore(options))
        {
            store.WarmUp();
            var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
            cache.ReloadFromStore();

            var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
            var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
            var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
            var svc = new WorkspacePolicyService(
                store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
                NullLogger<WorkspacePolicyService>.Instance, cache);

            var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest(
                Name: "BillingWorker",
                Path: nonCanonicalInputPath,
                InitialAgentName: "Claude Code",
                AttachGuard: true));

            Assert.True(reg.Ok, reg.Error);
            Assert.NotNull(reg.Workspace);
            Assert.StartsWith("ws-", reg.Workspace!.Id, StringComparison.Ordinal);
            Assert.False(reg.Workspace.Path.EndsWith('\\'));
            Assert.DoesNotContain("\\.\\", reg.Workspace.Path, StringComparison.Ordinal);

            registeredWsId = reg.Workspace.Id;
            registeredAgentId = reg.Workspace.Agents[0].Id;

            Assert.True(store.VerifyIntegrity(out var storeErr), storeErr);
            Assert.False(store.IsTamperedDenyAll);
        }

        // Simulate a concurrent/secondary save through SecureGuardrailStore directly (re-encrypts with fresh random salt & nonce).
        using (var directStore = new SecureGuardrailStore(vaultDir))
        {
            var project = directStore.LoadProject(registeredWsId);
            Assert.NotNull(project);
            directStore.SaveProject(project!);
        }

        // Simulate full daemon restart: fresh WorkspaceGuardrailStore + fresh RuleSnapshotCache + SQLite query.
        var readmePath = Path.Combine(wsDir, "README.md");
        File.WriteAllText(readmePath, "# BillingWorker");
        using (var restartedStore = new WorkspaceGuardrailStore(options))
        {
            restartedStore.WarmUp();
            Assert.True(restartedStore.VerifyIntegrity(out var restartErr), restartErr);
            Assert.False(restartedStore.IsTamperedDenyAll);

            var restartedCache = new RuleSnapshotCache(restartedStore, NullLogger<RuleSnapshotCache>.Instance);
            restartedCache.ReloadFromStore();
            Assert.False(restartedCache.Current.IsTamperedDenyAll);

            var reloadedWs = restartedStore.GetWorkspace(registeredWsId);
            Assert.NotNull(reloadedWs);
            Assert.Equal("BillingWorker", reloadedWs!.Name);

            Assert.True(restartedCache.Current.AgentsById.TryGetValue(registeredAgentId, out var compiled));
            Assert.Equal(PolicyRuleDecision.Allow, compiled!.PermissionsByTool["read_file"].Decision);

            var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
            var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
            var proxyLifecycle = new ProxyLifecycleService(proxyRepo, restartedStore, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
            var restartedSvc = new WorkspacePolicyService(
                restartedStore, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
                NullLogger<WorkspacePolicyService>.Instance, restartedCache);
            var snapshot = await restartedSvc.GetStateSnapshotAsync();
            Assert.Contains(snapshot.Workspaces, w => w.Id == registeredWsId);

            var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
            var policySvc = new PolicyEvaluationService(
                restartedStore, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
                NullLogger<PolicyEvaluationService>.Instance, restartedCache);
            var cleanEval = await policySvc.EvaluateToolCallAsync(new ToolEvaluateRequest(
                CallId: "call-clean",
                AgentId: registeredAgentId,
                Tool: "read_file",
                ArgumentsJson: JsonSerializer.Serialize(new { path = readmePath })));
            Assert.Equal(TelemetryDecision.Allowed, cleanEval.TelemetryDecision);
        }

        // Actual tampering of the sealed project file must still trip Deny-All lockdown.
        var projectFile = Path.Combine(vaultDir, "projects", $"{registeredWsId}.aegisx");
        Assert.True(File.Exists(projectFile));
        File.SetAttributes(projectFile, FileAttributes.Normal);
        var bytes = File.ReadAllBytes(projectFile);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(projectFile, bytes);

        using (var tamperedStore = new WorkspaceGuardrailStore(options))
        {
            Assert.False(tamperedStore.VerifyIntegrity(out var tamperErr));
            Assert.False(string.IsNullOrWhiteSpace(tamperErr));
            Assert.True(tamperedStore.IsTamperedDenyAll);

            var tamperedCache = new RuleSnapshotCache(tamperedStore, NullLogger<RuleSnapshotCache>.Instance);
            tamperedCache.ReloadFromStore();
            Assert.True(tamperedCache.Current.IsTamperedDenyAll);

            var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
            var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
            var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
            var tamperedPolicySvc = new PolicyEvaluationService(
                tamperedStore, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
                NullLogger<PolicyEvaluationService>.Instance, tamperedCache);
            var deniedEval = await tamperedPolicySvc.EvaluateToolCallAsync(new ToolEvaluateRequest(
                CallId: "call-tamper",
                AgentId: registeredAgentId,
                Tool: "read_file",
                ArgumentsJson: JsonSerializer.Serialize(new { path = readmePath })));
            Assert.Equal(TelemetryDecision.Blocked, deniedEval.TelemetryDecision);
        }
    }

    [Fact]
    public async Task RegisterWorkspace_RollsBackPartialVaultFiles_WhenMidTransactionStepFails()
    {
        using var temp = new TempDirectoryScope("aegisx-reg-rollback");
        var wsDir = temp.CreateSubdirectory("RollbackTarget");
        var vaultDir = temp.CreateSubdirectory("vault");

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        var bootstrapper = new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var failingCache = new ThrowingRuleSnapshotCache();

        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, failingCache);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest(
            Name: "RollbackTarget",
            Path: wsDir,
            InitialAgentName: "Claude Code"));

        Assert.False(reg.Ok);
        Assert.Contains("Simulated cache failure", reg.Error);
        Assert.Empty(store.LoadAllWorkspaces());
        Assert.True(store.VerifyIntegrity(out var cleanErr), cleanErr);

        var projectsDir = Path.Combine(vaultDir, "projects");
        if (Directory.Exists(projectsDir))
        {
            Assert.Empty(Directory.EnumerateFiles(projectsDir, "*.aegisx"));
        }
    }

    private sealed class ThrowingRuleSnapshotCache : IRuleSnapshotCache
    {
        public RuleCacheSnapshot Current => RuleCacheSnapshot.EmptyDenyAll("unused");
        public RuleCacheSnapshot ReloadFromStore() => throw new InvalidOperationException("Simulated cache failure");
        public void MarkTamperedDenyAll(string reason) { }
    }

    [Fact]
    public async Task RegisterTwoWorkspacesSequentially_ReloadIntoFreshStoresPassesZeroHmacErrors_UntilByteTampered()
    {
        using var temp = new TempDirectoryScope("aegisx-two-ws-hmac");
        var wsDir1 = temp.CreateSubdirectory("ProjectOne");
        var wsDir2 = temp.CreateSubdirectory("ProjectTwo");
        var vaultDir = temp.CreateSubdirectory("vault");

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
                TelemetryDatabasePath = Path.Combine(temp.Path, "telemetry.db"),
                LogsDirectory = temp.CreateSubdirectory("logs")
            }
        });

        using var connFactory = new SqliteConnectionFactory(options.Value.Storage.TelemetryDatabasePath, "WAL");
        var bootstrapper = new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);

        string wsId1;
        string wsId2;
        using (var store = new WorkspaceGuardrailStore(options))
        {
            store.WarmUp();
            var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
            cache.ReloadFromStore();

            var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
            var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
            var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
            var svc = new WorkspacePolicyService(
                store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
                NullLogger<WorkspacePolicyService>.Instance, cache);

            var reg1 = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("ProjectOne", wsDir1, "Agent One", AttachGuard: true));
            var reg2 = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("ProjectTwo", wsDir2, "Agent Two", AttachGuard: true));

            Assert.True(reg1.Ok, reg1.Error);
            Assert.True(reg2.Ok, reg2.Error);
            wsId1 = reg1.Workspace!.Id;
            wsId2 = reg2.Workspace!.Id;
        }

        // Verify concurrent reads/reloads into brand-new SecureGuardrailStore and WorkspaceGuardrailStore instances succeed with zero HMAC errors.
        using (var freshCoreStore = new SecureGuardrailStore(vaultDir))
        {
            Assert.True(freshCoreStore.VerifyIntegrity(out var coreErr), coreErr);
            Assert.True(freshCoreStore.TryLoadAllProjectsVerified(out var coreProjects, out var loadErr), loadErr);
            Assert.Equal(2, coreProjects.Count);
            Assert.Contains(coreProjects, p => p.Id == wsId1 && p.Name == "ProjectOne");
            Assert.Contains(coreProjects, p => p.Id == wsId2 && p.Name == "ProjectTwo");
        }

        using (var freshDaemonStore = new WorkspaceGuardrailStore(options))
        {
            freshDaemonStore.WarmUp();
            Assert.True(freshDaemonStore.VerifyIntegrity(out var daemonErr), daemonErr);
            Assert.False(freshDaemonStore.IsTamperedDenyAll);
            var reloaded = freshDaemonStore.LoadAllWorkspaces();
            Assert.Equal(2, reloaded.Count);
        }

        // Flip one byte inside the second project vault file and verify brand-new stores detect tampering immediately.
        var targetFile = Path.Combine(vaultDir, "projects", $"{wsId2}.aegisx");
        Assert.True(File.Exists(targetFile));
        File.SetAttributes(targetFile, FileAttributes.Normal);
        var bytes = File.ReadAllBytes(targetFile);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(targetFile, bytes);

        using (var tamperedCoreStore = new SecureGuardrailStore(vaultDir))
        {
            Assert.False(tamperedCoreStore.VerifyIntegrity(out var tamperErr));
            Assert.False(string.IsNullOrWhiteSpace(tamperErr));
        }

        using (var tamperedDaemonStore = new WorkspaceGuardrailStore(options))
        {
            Assert.False(tamperedDaemonStore.VerifyIntegrity(out var tamperErr));
            Assert.False(string.IsNullOrWhiteSpace(tamperErr));
            Assert.True(tamperedDaemonStore.IsTamperedDenyAll);
        }
    }

    [Fact]
    public void WarmUp_UpgradesUnsealedPreHmacVault_AndAllowsSubsequentSaves()
    {
        using var temp = new TempDirectoryScope("aegisx-prehmac-upgrade");
        var wsDir1 = temp.CreateSubdirectory("LegacyProject");
        var wsDir2 = temp.CreateSubdirectory("NewProject");
        var vaultDir = temp.CreateSubdirectory("vault");

        using (var initialStore = new SecureGuardrailStore(vaultDir))
        {
            initialStore.SaveProject(TestFactories.CreateWorkspace(wsDir1, workspaceId: "ws-legacy1", agentId: "ag-legacy1"));
        }

        // Simulate a legacy vault from before HMAC manifest existed (index + project + master key only).
        var manifestPath = Path.Combine(vaultDir, "vault.manifest.aegisx");
        var hmacKeyPath = Path.Combine(vaultDir, "vault.hmac.key.aegisx");
        File.SetAttributes(manifestPath, FileAttributes.Normal);
        File.SetAttributes(hmacKeyPath, FileAttributes.Normal);
        File.Delete(manifestPath);
        File.Delete(hmacKeyPath);

        using (var daemonStore = new WorkspaceGuardrailStore(vaultDir))
        {
            daemonStore.WarmUp();
            Assert.False(daemonStore.IsTamperedDenyAll);
            Assert.True(daemonStore.VerifyIntegrity(out var err), err);
            Assert.Single(daemonStore.LoadAllWorkspaces());

            daemonStore.SaveWorkspace(TestFactories.CreateWorkspace(wsDir2, workspaceId: "ws-new2", agentId: "ag-new2"));
            Assert.Equal(2, daemonStore.LoadAllWorkspaces().Count);
        }

        using (var reopened = new WorkspaceGuardrailStore(vaultDir))
        {
            Assert.True(reopened.VerifyIntegrity(out var err), err);
            Assert.Equal(2, reopened.LoadAllWorkspaces().Count);
        }
    }

    [Fact]
    public async Task AgentDiscovery_DetectsNewWrapperProcessEmitsStartedAndInstantExited()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-live-proc-delta");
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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        using var worker = new AgentDiscoveryWorker(discovery, broadcaster, NullLogger<AgentDiscoveryWorker>.Instance);

        var startedTcs = new TaskCompletionSource<DetectedAgentDto>(TaskCreationOptions.RunContinuationsAsynchronously);
        var exitedTcs = new TaskCompletionSource<AgentExitedEvent>(TaskCreationOptions.RunContinuationsAsynchronously);

        using Process spawned = new()
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = "/c claude --version & ping -n 30 127.0.0.1 >nul",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };

        try
        {
            Assert.True(spawned.Start());
            int targetPid = spawned.Id;

            discovery.AgentStarted += dto =>
            {
                if (dto.Pid == targetPid)
                {
                    startedTcs.TrySetResult(dto);
                }
            };

            discovery.AgentExited += evt =>
            {
                if (evt.Pid == targetPid)
                {
                    exitedTcs.TrySetResult(evt);
                }
            };

            using var workerCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await worker.StartAsync(workerCts.Token);

            var detected = await startedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(targetPid, detected.Pid);
            Assert.Equal(AgentSourceType.CLI, detected.SourceType);

            // Second scan pass must reuse cached (PID, StartTime) sample and NOT re-emit agent.started.
            bool duplicateStart = false;
            discovery.AgentStarted += dto =>
            {
                if (dto.Pid == targetPid) duplicateStart = true;
            };
            await discovery.ScanAsync(workerCts.Token);
            Assert.False(duplicateStart);

            // Terminating the process must immediately trigger Process.Exited / WaitForExitAsync eviction & agent.exited.
            spawned.Kill(entireProcessTree: true);
            var exited = await exitedTcs.Task.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(targetPid, exited.Pid);
            Assert.DoesNotContain(discovery.GetCachedSnapshot().Agents, a => a.Pid == targetPid);

            await worker.StopAsync(CancellationToken.None);
        }
        finally
        {
            try
            {
                if (!spawned.HasExited)
                {
                    spawned.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }
        }
    }

    [Fact]
    public async Task AgentDiscovery_MergingProxyRegistrationAndUnregistration_EmitsAgentUpdatedGuardedState()
    {
        using var temp = new TempDirectoryScope("aegisx-proxy-guard-merge");
        var wsDir = temp.CreateSubdirectory("GuardedApp");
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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-merge", agentId: "ag-merge");
        store.SaveWorkspace(ws);

        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);
        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance, discovery);

        const int simulatedPid = 44551;
        var startedEvents = new List<DetectedAgentDto>();
        var updatedEvents = new List<DetectedAgentDto>();
        discovery.AgentStarted += dto => { if (dto.Pid == simulatedPid) startedEvents.Add(dto); };
        discovery.AgentUpdated += dto => { if (dto.Pid == simulatedPid) updatedEvents.Add(dto); };

        var procSample = new AgentDiscoveryService.ProcessSample(
            simulatedPid,
            "claude",
            $"claude --workspace \"{wsDir}\"",
            null,
            DateTimeOffset.UtcNow);

        // Initial detection -> Unguarded + agent.started
        discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            [ws],
            [procSample],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            DateTimeOffset.UtcNow,
            attachExitWatchers: false);

        var initial = Assert.Single(startedEvents);
        Assert.False(initial.IsGuarded);

        // Register active MCP proxy for same PID -> flips immediately to Guarded + emits agent.updated
        var reg = await proxyLifecycle.RegisterProxyAsync(new ProxyRegisterRequest("ag-merge", wsDir, simulatedPid));
        Assert.True(reg.Ok);

        var guardedUpdate = Assert.Single(updatedEvents);
        Assert.True(guardedUpdate.IsGuarded);
        Assert.Equal(reg.ProxyId, guardedUpdate.GuardedProxyId);

        // Unregister proxy -> flips back to Unguarded + emits second agent.updated
        await proxyLifecycle.UnregisterProxyAsync(new ProxyUnregisterRequest(reg.ProxyId!, simulatedPid));
        Assert.Equal(2, updatedEvents.Count);
        Assert.False(updatedEvents[1].IsGuarded);
        Assert.Null(updatedEvents[1].GuardedProxyId);
    }

    [Fact]
    public async Task AgentDiscovery_SilentlySuppressesWebServersBrowsersAndSystemProcesses_ZeroPhantomAgents()
    {
        using var temp = new TempDirectoryScope("aegisx-silent-filter");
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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var openAiIp = IPAddress.Parse("104.18.2.2");
        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            new(5001, "node", "node node_modules/.bin/next dev -p 3000", null),
            new(5002, "node", "node vite --port 5173", null),
            new(5003, "python", "python -m uvicorn app.main:app --port 8000", null),
            new(5004, "dotnet", "dotnet run --urls http://localhost:5000", null),
            new(5005, "java", "java -jar app.jar --spring-boot --server.port=8080", null),
            new(5006, "postgres", "postgres -D /data", null),
            new(5007, "redis-server", "redis-server *:6379", null),
            new(5008, "chrome", "chrome.exe --profile-directory=Default", null),
            new(5009, "msedge", "msedge.exe", null),
            new(5010, "svchost", null, null)
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(5001, 2, IPAddress.Loopback, 3000, IPAddress.Any, 0),
            new(5002, 2, IPAddress.Loopback, 5173, IPAddress.Any, 0),
            new(5003, 2, IPAddress.Loopback, 8000, IPAddress.Any, 0),
            new(5004, 2, IPAddress.Loopback, 5000, IPAddress.Any, 0),
            new(5005, 2, IPAddress.Loopback, 8080, IPAddress.Any, 0),
            new(5006, 2, IPAddress.Loopback, 5432, IPAddress.Any, 0),
            new(5007, 2, IPAddress.Loopback, 6379, IPAddress.Any, 0),
            new(5008, 5, IPAddress.Parse("192.168.1.10"), 55001, openAiIp, 443),
            new(5009, 5, IPAddress.Parse("192.168.1.10"), 55002, openAiIp, 443)
        };

        var remoteHosts = new Dictionary<IPAddress, string> { [openAiIp] = "api.openai.com" };

        var snapshot = discovery.AnalyzeSystemState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            processes,
            sockets,
            remoteHosts,
            DateTimeOffset.UtcNow);

        Assert.Empty(snapshot.Agents);
    }

    [Fact]
    public async Task AgentDiscovery_FoldsElectronHelpersAndChildMcpServersIntoSingleParentAgentRow()
    {
        using var temp = new TempDirectoryScope("aegisx-tree-fold");
        var wsDir = temp.CreateSubdirectory("FoldedWorkspace");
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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var ws = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-fold", agentId: "ag-cursor");
        store.SaveWorkspace(ws);

        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            new(6000, "cursor", $"\"C:\\Programs\\Cursor\\Cursor.exe\" \"{wsDir}\"", null, DateTimeOffset.UtcNow, wsDir, ParentPid: 100),
            new(6001, "cursor", "Cursor.exe --type=renderer", null, DateTimeOffset.UtcNow, wsDir, ParentPid: 6000),
            new(6002, "cursor", "Cursor.exe --type=gpu-process", null, DateTimeOffset.UtcNow, wsDir, ParentPid: 6000),
            new(6003, "node", $"node npx -y @modelcontextprotocol/server-filesystem \"{wsDir}\"", null, DateTimeOffset.UtcNow, wsDir, ParentPid: 6000),
            new(6004, "uvx", "uvx mcp-server-github", null, DateTimeOffset.UtcNow, wsDir, ParentPid: 6000)
        };

        var proxies = new List<ActiveProxyRecord>
        {
            new("proxy-fold", "ag-cursor", "ws-fold", 6003, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, ParentPid: 6000)
        };

        var snapshot = discovery.AnalyzeSystemState(
            proxies,
            [ws],
            processes,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            DateTimeOffset.UtcNow);

        var singleRow = Assert.Single(snapshot.Agents);
        Assert.Equal(6000, singleRow.Pid);
        Assert.Equal("Cursor Agent", singleRow.Name);
        Assert.Equal(AgentSourceType.IDE, singleRow.SourceType);
        Assert.True(singleRow.IsGuarded);
        Assert.Equal("proxy-fold", singleRow.GuardedProxyId);
        Assert.Equal(2, singleRow.AttachedMcpCount);
        Assert.NotNull(singleRow.AttachedMcpServers);
        Assert.Contains("filesystem", singleRow.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("github", singleRow.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(4, singleRow.ChildPids?.Count);
    }

    [Fact]
    public async Task GuardProject_PersistsSqliteBoundaries_WrapsAndRestoresMcpBackups_AndEnforcesShellChildRules()
    {
        using var temp = new TempDirectoryScope("aegisx-real-guard");
        var wsDir = temp.CreateSubdirectory("GuardedRepo");
        var mcpJsonPath = temp.CreateFile(Path.Combine("GuardedRepo", ".mcp.json"), """
            {
              "mcpServers": {
                "filesystem": {
                  "command": "npx",
                  "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
                }
              }
            }
            """);

        var geminiDir = temp.CreateSubdirectory(Path.Combine("GuardedRepo", ".gemini"));
        var geminiSettingsPath = temp.CreateFile(Path.Combine("GuardedRepo", ".gemini", "settings.json"), """
            {
              "mcpServers": {
                "git": {
                  "command": "uvx",
                  "args": ["mcp-server-git"]
                }
              }
            }
            """);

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
        var mcpLog = new CapturingLogger<McpConfigWrapperService>();
        var mcpWrapper = new McpConfigWrapperService(options, mcpLog);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        using var folderWatcher = new ProjectFolderGuardWorker(
            store, cache, discovery, policyEval, NullLogger<ProjectFolderGuardWorker>.Instance);

        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery, boundaryRepo, mcpWrapper, folderWatcher);

        var res = await svc.AutoGuardWorkspaceAsync(new WorkspaceAutoGuardRequest(
            WorkspacePath: wsDir,
            InitialAgentName: "Claude Code"));

        Assert.True(res.Ok, res.Error);
        Assert.NotNull(res.WrappedConfigPaths);
        Assert.True(res.WrappedConfigPaths!.Count > 0, $"wsPath='{res.Workspace?.Path}', logs='{string.Join(" | ", mcpLog.Messages)}'");
        Assert.Contains(mcpJsonPath, res.WrappedConfigPaths!);
        Assert.Contains(geminiSettingsPath, res.WrappedConfigPaths!);
        Assert.True(File.Exists($"{mcpJsonPath}.bak"));
        Assert.True(File.Exists($"{geminiSettingsPath}.bak"));

        var agentId = res.Workspace!.Agents[0].Id;

        // Validate generated MCP proxy wrapper config structure (--agent, --pipe, --workspace, --target, --).
        using (var mcpDoc = JsonDocument.Parse(File.ReadAllText(mcpJsonPath)))
        {
            var fsEntry = mcpDoc.RootElement.GetProperty("mcpServers").GetProperty("filesystem");
            Assert.EndsWith("AegisX.McpProxy.exe", fsEntry.GetProperty("command").GetString(), StringComparison.OrdinalIgnoreCase);
            var args = fsEntry.GetProperty("args").EnumerateArray().Select(e => e.GetString()).ToList();
            Assert.Contains("--agent", args);
            Assert.Contains(agentId, args);
            Assert.Contains("--pipe", args);
            Assert.Contains("--workspace", args);
            Assert.Contains("--target", args);
            Assert.Contains("npx", args);
            Assert.Contains("--", args);
        }

        // Verify SQLite WAL persisted workspace boundary & guardrail rules cleanly.
        using (var conn = await connFactory.OpenConnectionAsync())
        {
            using var wsCmd = conn.CreateCommand();
            wsCmd.CommandText = "SELECT COUNT(*) FROM guarded_workspaces WHERE id = $id AND guard_enabled = 1;";
            wsCmd.Parameters.AddWithValue("$id", res.Workspace.Id);
            Assert.Equal(1L, Convert.ToInt64(await wsCmd.ExecuteScalarAsync()));

            using var ruleCmd = conn.CreateCommand();
            ruleCmd.CommandText = "SELECT COUNT(*) FROM guardrail_rules WHERE workspace_id = $id;";
            ruleCmd.Parameters.AddWithValue("$id", res.Workspace.Id);
            Assert.Equal(10L, Convert.ToInt64(await ruleCmd.ExecuteScalarAsync()));
        }

        // 1) Allow: safe read inside guarded project root.
        var readmePath = temp.CreateFile(Path.Combine("GuardedRepo", "README.md"), "# Repo");
        var allowEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            CallId: "guard-allow-1",
            AgentId: agentId,
            Tool: "read_file",
            ArgumentsJson: JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal(TelemetryDecision.Allowed, allowEval.TelemetryDecision);
        Assert.Equal("Allow", allowEval.Decision);

        // 2) Block: secret file access + outside workspace path + blocked shell regex.
        var secretPath = temp.CreateFile(Path.Combine("GuardedRepo", ".env"), "API_KEY=secret");
        var secretBlockEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            CallId: "guard-block-secret",
            AgentId: agentId,
            Tool: "read_file",
            ArgumentsJson: JsonSerializer.Serialize(new { path = secretPath })));
        Assert.Equal(TelemetryDecision.Blocked, secretBlockEval.TelemetryDecision);

        var blockedDecision = await folderWatcher.EvaluateChildShellCommandAsync(
            999999,
            agentId,
            "rm -rf ./src",
            CancellationToken.None);
        Assert.Equal(TelemetryDecision.Blocked, blockedDecision.TelemetryDecision);

        // 3) Binary Agent Command Rules: write_file & execute_command default to Block cleanly,
        //    and explicitly updating write_file -> Allow immediately allows writes.
        var blockedWriteEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            CallId: "guard-block-write",
            AgentId: agentId,
            Tool: "write_file",
            ArgumentsJson: JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal(TelemetryDecision.Blocked, blockedWriteEval.TelemetryDecision);
        Assert.Equal("Block", blockedWriteEval.Decision);

        var blockedShellEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            CallId: "guard-block-shell",
            AgentId: agentId,
            Tool: "execute_command",
            ArgumentsJson: JsonSerializer.Serialize(new { command = "npm run build" })));
        Assert.Equal(TelemetryDecision.Blocked, blockedShellEval.TelemetryDecision);
        Assert.Equal("Block", blockedShellEval.Decision);

        var allowWriteAck = await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
            AgentId: agentId,
            GuardAttached: true,
            Permissions: [new ToolPermissionDto("write_file", "Write files", PolicyRuleDecision.Allow, IsCustomized: true)],
            PathJailPatterns: res.Workspace.Agents[0].PathJailPatterns.ToList(),
            ShellRegexPatterns: []));
        Assert.True(allowWriteAck.Ok, allowWriteAck.Message);

        var allowedWriteEval = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            CallId: "guard-allow-write",
            AgentId: agentId,
            Tool: "write_file",
            ArgumentsJson: JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal(TelemetryDecision.Allowed, allowedWriteEval.TelemetryDecision);
        Assert.Equal("Allow", allowedWriteEval.Decision);

        // Toggle Guard OFF restores original .bak MCP configs seamlessly.
        var toggleOff = await svc.ToggleWorkspaceGuardAsync(new WorkspaceToggleGuardRequest(res.Workspace.Id, Enabled: false));
        Assert.True(toggleOff.Ok);
        Assert.False(File.Exists($"{mcpJsonPath}.bak"));
        Assert.DoesNotContain("AegisX.McpProxy.exe", File.ReadAllText(mcpJsonPath));
    }

    [Fact]
    public async Task AgentDiscovery_TerminalShellShimLineageAndMarkerClimbing_AttributesExactProjectAndSingleRow()
    {
        using var temp = new TempDirectoryScope("aegisx-shim-lineage");
        var projectRoot = temp.CreateSubdirectory("RealProject");
        temp.CreateSubdirectory(Path.Combine("RealProject", ".git"));
        temp.CreateFile(Path.Combine("RealProject", "package.json"), "{\"name\":\"real-project\"}");
        var nestedDir = temp.CreateSubdirectory(Path.Combine("RealProject", "src", "api"));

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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;

        // Sweep 1: WindowsTerminal (8100) -> pwsh (8101, CWD = nested subfolder) -> cmd shim (8102) -> claude CLI (8103) -> child MCP (8104)
        var sweep1 = new List<AgentDiscoveryService.ProcessSample>
        {
            new(8100, "windowsterminal", "WindowsTerminal.exe", null, t0, null, ParentPid: 100),
            new(8101, "pwsh", "pwsh.exe -NoLogo", null, t0, PebWorkingDirectory: nestedDir, ParentPid: 8100),
            new(8102, "cmd", "cmd.exe /c claude.cmd", null, t0, null, ParentPid: 8101),
            new(8103, "claude", "node @anthropic-ai/claude-code", null, t0, PebWorkingDirectory: null, ParentPid: 8102),
            new(8104, "node", "node npx -y @modelcontextprotocol/server-filesystem", null, t0, PebWorkingDirectory: null, ParentPid: 8103)
        };
        var snap1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            sweep1,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);
        var initialRow = Assert.Single(snap1.Agents);
        Assert.Equal(8103, initialRow.Pid);

        // Sweep 2 (200ms later): transient cmd shim (8102) has exited, while claude CLI (8103, parent=8102) + child MCP (8104, parent=8103) stay running via 60s tombstone.
        var t1 = t0.AddMilliseconds(200);
        var sweep2 = new List<AgentDiscoveryService.ProcessSample>
        {
            new(8100, "windowsterminal", "WindowsTerminal.exe", null, t0, null, ParentPid: 100),
            new(8101, "pwsh", "pwsh.exe -NoLogo", null, t0, PebWorkingDirectory: nestedDir, ParentPid: 8100),
            new(8103, "claude", "node @anthropic-ai/claude-code", null, t0, PebWorkingDirectory: null, ParentPid: 8102),
            new(8104, "node", "node npx -y @modelcontextprotocol/server-filesystem", null, t0, PebWorkingDirectory: null, ParentPid: 8103)
        };

        var snap2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            sweep2,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t1);

        var row = Assert.Single(snap2.Agents);
        Assert.Equal(8103, row.Pid);
        Assert.Equal("Claude Code", row.Name);
        Assert.Equal("Windows Terminal", row.TerminalHost);
        Assert.Equal("pwsh", row.ShellProcess);
        Assert.Equal(1, row.AttachedMcpCount);
        Assert.Contains("filesystem", row.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(8104, row.ChildPids!);
        // Tier 4 Shell CWD climbed from nestedDir (RealProject/src/api) up to projectRoot (RealProject via .git/package.json).
        Assert.Equal(projectRoot, row.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Shell CWD", row.AttributionSource);
    }

    [Fact]
    public async Task AgentDiscovery_EmptyOrOnlyNonAiPorts_ReturnsZeroActiveAgents()
    {
        using var temp = new TempDirectoryScope("aegisx-zero-default");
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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var emptySnap = discovery.AnalyzeSystemState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            Array.Empty<AgentDiscoveryService.ProcessSample>(),
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            DateTimeOffset.UtcNow);
        Assert.Empty(emptySnap.Agents);
        Assert.Empty(emptySnap.WorkspaceSuggestions);

        var devProcesses = new List<AgentDiscoveryService.ProcessSample>
        {
            new(9001, "node", "node next dev -p 3000", null),
            new(9002, "python", "python -m uvicorn main:app --port 8000", null),
            new(9003, "dotnet", "dotnet run --urls http://localhost:8080", null),
            new(9004, "chrome", "chrome.exe", null)
        };
        var devSockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(9001, 2, IPAddress.Loopback, 3000, IPAddress.Any, 0),
            new(9002, 2, IPAddress.Loopback, 8000, IPAddress.Any, 0),
            new(9003, 2, IPAddress.Loopback, 8080, IPAddress.Any, 0)
        };

        var filteredSnap = discovery.AnalyzeSystemState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            devProcesses,
            devSockets,
            new Dictionary<IPAddress, string>(),
            DateTimeOffset.UtcNow);
        Assert.Empty(filteredSnap.Agents);
    }

    [Fact]
    public async Task GuardDetectedAgent_ZeroHmacErrors_BroadcastsVerdictRecordedAndEnforcesRules()
    {
        using var temp = new TempDirectoryScope("aegisx-guard-detected");
        var wsDir = temp.CreateSubdirectory("GuardDetectedApp");
        var readmePath = temp.CreateFile(Path.Combine("GuardDetectedApp", "README.md"), "# App");
        var envPath = temp.CreateFile(Path.Combine("GuardDetectedApp", ".env"), "SECRET=1");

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
        var mcpWrapper = new McpConfigWrapperService(options, NullLogger<McpConfigWrapperService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        using var folderWatcher = new ProjectFolderGuardWorker(
            store, cache, discovery, policyEval, NullLogger<ProjectFolderGuardWorker>.Instance);

        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery, boundaryRepo, mcpWrapper, folderWatcher);

        // Attach a client subscriber stream to verify verdict.recorded NDJSON frames.
        using var ms = new MemoryStream();
        await using var clientStream = new NdjsonPipeStream(ms, leaveOpen: true);
        broadcaster.RegisterSubscriber("sub-verdict", clientStream);

        // Simulate active unguarded agent running in wsDir
        var simAgents = new List<AgentDiscoveryService.ProcessSample>
        {
            new(7777, "claude", $"claude --cwd \"{wsDir}\"", null, DateTimeOffset.UtcNow, wsDir)
        };
        var initialSnap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            simAgents,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            DateTimeOffset.UtcNow);
        var unguardedDto = Assert.Single(initialSnap.Agents);
        Assert.False(unguardedDto.IsGuarded);

        // Click "Guard Project" via GuardDetectedAgentAsync -> zero HMAC integrity errors across fresh reload
        var guardResp = await svc.GuardDetectedAgentAsync(new AgentGuardRequest(
            DetectedAgentId: unguardedDto.Id));
        Assert.True(guardResp.Ok, guardResp.Error);
        Assert.NotNull(guardResp.Workspace);

        using (var reopenedStore = new WorkspaceGuardrailStore(options))
        {
            reopenedStore.WarmUp();
            Assert.True(reopenedStore.VerifyIntegrity(out var integrityErr), integrityErr);
            Assert.False(reopenedStore.IsTamperedDenyAll);
        }

        var agentId = guardResp.Workspace!.Agents[0].Id;

        // Allow: read_file inside project
        var allowRes = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "c-allow", agentId, "read_file", JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal(TelemetryDecision.Allowed, allowRes.TelemetryDecision);

        // Block: protected secret file
        var blockRes = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "c-block", agentId, "read_file", JsonSerializer.Serialize(new { path = envPath })));
        Assert.Equal(TelemetryDecision.Blocked, blockRes.TelemetryDecision);

        // Binary command rule enforcement: write_file defaults to Block in Projects & Rules
        var writeRes = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "c-write-block", agentId, "write_file", JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal(TelemetryDecision.Blocked, writeRes.TelemetryDecision);
        Assert.Equal("Block", writeRes.Decision);

        // Confirm verdict.recorded events arrived over NDJSON pipe stream.
        ms.Position = 0;
        var envelopes = new List<IpcEnvelope>();
        await using var readerStream = new NdjsonPipeStream(ms, leaveOpen: true);
        while (await readerStream.ReadEnvelopeAsync() is { } env)
        {
            envelopes.Add(env);
        }
        Assert.Contains(envelopes, e => e.Type == IpcMessageTypes.VerdictRecorded);
    }

    [Fact]
    public async Task AgentDiscovery_RejectsBareUserProfileGlobalMcp_AndKeepsMultiTerminalSessionsDistinct()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.True(ProjectAttributionEngine.IsNeutralDirectory(userProfile));
        Assert.True(ProjectAttributionEngine.IsNeutralDirectory(Path.Combine(userProfile, ".gemini", "antigravity-cli", "skills")));
        Assert.False(ProjectAttributionEngine.IsNeutralDirectory(Path.Combine(userProfile, "Downloads", "my-app")));
        Assert.False(ProjectAttributionEngine.IsNeutralDirectory(@"F:\other-repo"));

        if (OperatingSystem.IsWindows())
        {
            var selfPeb = AegisX.Daemon.Native.NtProcessReader.ReadPebDetailsSafe(Environment.ProcessId, includeEnvironment: true);
            Assert.False(string.IsNullOrWhiteSpace(selfPeb.WorkingDirectory));
            Assert.False(string.IsNullOrWhiteSpace(selfPeb.CommandLine));
            Assert.Equal(
                Environment.CurrentDirectory.TrimEnd('\\', '/'),
                selfPeb.WorkingDirectory!.TrimEnd('\\', '/'),
                ignoreCase: true);
        }

        using var temp = new TempDirectoryScope("aegisx-multi-agy");
        var folderA = temp.CreateSubdirectory("SessionAlpha");
        var folderB = temp.CreateSubdirectory("SessionBeta");
        temp.CreateFile(Path.Combine("SessionAlpha", "package.json"), "{\"name\":\"alpha\"}");
        temp.CreateFile(Path.Combine("SessionBeta", "pyproject.toml"), "[project]\nname = \"beta\"");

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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            // Shared GUI hosts that must never leak CWD into tab sessions:
            new(9000, "windowsterminal", "WindowsTerminal.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 100),

            // Session 1: powershell -> agy in folderA + global filesystem MCP pointing at bare %USERPROFILE% + .gemini
            new(9001, "powershell", "powershell.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 9000),
            new(9010, "agy", "agy.exe", null, t0, PebWorkingDirectory: folderA, ParentPid: 9001),
            new(9011, "cmd", "cmd.exe /c npx.cmd -y @modelcontextprotocol/server-filesystem", null, t0, PebWorkingDirectory: folderA, ParentPid: 9010),
            new(9012, "node", $"node server-filesystem/dist/index.js \"{userProfile}\" \"{Path.Combine(userProfile, ".gemini", "skills")}\"", null, t0, PebWorkingDirectory: folderA, ParentPid: 9011),

            // Session 2: second tab pwsh -> agy running via INIT_CWD in folderB
            new(9002, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 9000),
            new(9020, "agy", "agy.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 9002,
                ProjectEnvVars: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["INIT_CWD"] = folderB })
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            processes,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        Assert.Equal(2, snap.Agents.Count);

        var row1 = Assert.Single(snap.Agents, a => a.Pid == 9010);
        Assert.Equal(folderA, row1.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Process CWD", row1.AttributionSource);
        Assert.Equal(1, row1.AttachedMcpCount);

        var row2 = Assert.Single(snap.Agents, a => a.Pid == 9020);
        Assert.Equal(folderB, row2.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Process Env", row2.AttributionSource);
        Assert.Equal("Windows Terminal", row2.TerminalHost);
        Assert.Equal("pwsh", row2.ShellProcess);
    }

    [Fact]
    public async Task AgentDiscovery_DownloadsApp1AndFDriveRepo2_StayDistinctWhilePwshOverridesNeutralUserProfileChildCwd()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var downloadsApp1 = Path.Combine(userProfile, "Downloads", "App1");
        const string fDriveRepo2 = @"F:\Repo2";

        Assert.True(ProjectAttributionEngine.IsNeutralDirectory(userProfile));
        Assert.False(ProjectAttributionEngine.IsNeutralDirectory(downloadsApp1));
        Assert.False(ProjectAttributionEngine.IsNeutralDirectory(fDriveRepo2));

        using var temp = new TempDirectoryScope("aegisx-step3-distinct");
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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            // Shared GUI hosts carrying neutral bare UserProfile
            new(9500, "windowsterminal", "WindowsTerminal.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 100),

            // Terminal tab 1: agy running in C:\Users\<user>\Downloads\App1
            new(9510, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: downloadsApp1, ParentPid: 9500),
            new(9511, "agy", "agy.exe", null, t0, PebWorkingDirectory: downloadsApp1, ParentPid: 9510),

            // Terminal tab 2: pwsh holding F:\Repo2 while agent/child processes hold neutral C:\Users\<user>
            new(9520, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: fDriveRepo2, ParentPid: 9500),
            new(9521, "agy", "agy.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 9520),
            new(9522, "node", $"node mcp-filesystem \"{userProfile}\"", null, t0, PebWorkingDirectory: userProfile, ParentPid: 9521)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            processes,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        Assert.Equal(2, snap.Agents.Count);

        var downloadsRow = Assert.Single(snap.Agents, a => a.Pid == 9511);
        Assert.Equal(downloadsApp1, downloadsRow.WorkingDirectory, ignoreCase: true);

        var fDriveRow = Assert.Single(snap.Agents, a => a.Pid == 9521);
        Assert.Equal(fDriveRepo2, fDriveRow.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Shell CWD", fDriveRow.AttributionSource);
        Assert.Equal("pwsh", fDriveRow.ShellProcess);
        Assert.Equal(1, fDriveRow.AttachedMcpCount);
    }

    [Fact]
    public async Task AgentDiscovery_IgnoresNonWorkspaceCliFlagsAndConfigDirs_UsesParentShellCwdAndTracksCdUpdates()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(userProfile));
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, "AppData", "Roaming", "AegisX")));
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, ".antigravity")));
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, ".gemini", "settings.json")));
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, ".claude")));
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, ".cursor")));
        Assert.True(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, ".vscode")));
        Assert.False(ProjectAttributionEngine.IsNonProjectPath(Path.Combine(userProfile, "Downloads", "RealApp")));
        Assert.False(ProjectAttributionEngine.IsNonProjectPath(@"F:\Projects\RealApp"));

        using var temp = new TempDirectoryScope("aegisx-cli-flag-filter");
        var fakeLogsDir = temp.CreateSubdirectory("RealLookingLogsDir");
        var fakeCacheDir = temp.CreateSubdirectory("RealLookingCacheDir");
        var fakeDataDir = temp.CreateSubdirectory("RealLookingUserDataDir");
        temp.CreateFile(Path.Combine("RealLookingUserDataDir", "package.json"), "{\"name\":\"not-a-project\"}");
        var appV1 = temp.CreateSubdirectory("ProjectOne");
        var appV2 = temp.CreateSubdirectory("ProjectTwo");
        temp.CreateFile(Path.Combine("ProjectOne", "package.json"), "{\"name\":\"one\"}");
        temp.CreateFile(Path.Combine("ProjectTwo", "package.json"), "{\"name\":\"two\"}");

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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var antiDir = Path.Combine(userProfile, ".antigravity");
        var geminiCfg = Path.Combine(userProfile, ".gemini", "settings.json");

        // Sweep 1: Agent launched from powershell.exe in F:\Projects\RealApp with misleading --user-data-dir / --logs-dir / --config / --cache-dir and child MCPs.
        var sweep1 = new List<AgentDiscoveryService.ProcessSample>
        {
            new(9700, "windowsterminal", "WindowsTerminal.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 100),
            new(9701, "powershell", "powershell.exe", null, t0, PebWorkingDirectory: @"F:\Projects\RealApp", ParentPid: 9700),
            new(9702, "agy",
                $"agy.exe --user-data-dir \"{fakeDataDir}\" --extensions-dir \"{antiDir}\" --config \"{geminiCfg}\" --logs-dir \"{fakeLogsDir}\" --cache-dir \"{fakeCacheDir}\"",
                null, t0, PebWorkingDirectory: userProfile, ParentPid: 9701),
            new(9703, "node", $"node npx -y blender-mcp \"{fakeDataDir}\"", null, t0, PebWorkingDirectory: appV1, ParentPid: 9702),
            new(9704, "node", $"node npx -y @modelcontextprotocol/server-brave-search \"{userProfile}\"", null, t0, PebWorkingDirectory: appV1, ParentPid: 9702)
        };

        var snap1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            sweep1,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        var row = Assert.Single(snap1.Agents);
        Assert.Equal(9702, row.Pid);
        Assert.Equal(@"F:\Projects\RealApp", row.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Shell CWD", row.AttributionSource);
        Assert.Equal(2, row.AttachedMcpCount);

        // Sweep 2: User runs `cd ProjectTwo` in powershell.exe -> ShellCwdChanged overrides stale agent CWD and emits agent.updated!
        DetectedAgentDto? updated = null;
        discovery.AgentUpdated += dto => { if (dto.Pid == 9702) updated = dto; };

        var t1 = t0.AddMilliseconds(150);
        var sweep2 = new List<AgentDiscoveryService.ProcessSample>
        {
            new(9700, "windowsterminal", "WindowsTerminal.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 100),
            new(9701, "powershell", "powershell.exe", null, t0, PebWorkingDirectory: appV2, ParentPid: 9700),
            new(9702, "agy", "agy.exe", null, t0, PebWorkingDirectory: appV1, ParentPid: 9701)
        };

        var snap2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            sweep2,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t1);

        var updatedRow = Assert.Single(snap2.Agents);
        Assert.Equal(appV2, updatedRow.WorkingDirectory, ignoreCase: true);
        Assert.NotNull(updated);
        Assert.Equal(appV2, updated!.WorkingDirectory, ignoreCase: true);
    }

    [Fact]
    public async Task AgentDiscovery_ClassifiesIdeAppCliDisambiguatesAndSuppressesPlainEditors()
    {
        using var temp = new TempDirectoryScope("aegisx-archetypes");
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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var ideFolder = temp.CreateSubdirectory("IdeRepo");
        var vsCodeFolder = temp.CreateSubdirectory("VsCodeAiRepo");
        var agyFolder = temp.CreateSubdirectory("AgyCliRepo");
        var claudeCliFolder = temp.CreateSubdirectory("ClaudeCliRepo");

        var anthropicIp = IPAddress.Parse("160.79.104.10");
        var resolvedHosts = new Dictionary<IPAddress, string>
        {
            [anthropicIp] = "api.anthropic.com"
        };

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            // 1. Plain Code.exe and plain Zed.exe without AI extensions/signals -> MUST be suppressed
            new(1100, "Code", "Code.exe", @"C:\Program Files\Microsoft VS Code\Code.exe", t0, PebWorkingDirectory: temp.Path, ParentPid: 100),
            new(1101, "Code", "Code.exe --type=extensionHost", @"C:\Program Files\Microsoft VS Code\Code.exe", t0, PebWorkingDirectory: temp.Path, ParentPid: 1100),
            new(1102, "zed", "Zed.exe", @"C:\Program Files\Zed\Zed.exe", t0, PebWorkingDirectory: temp.Path, ParentPid: 100),

            // 2. VS Code WITH Cline AI extension active -> promoted to Agentic IDE, extensionHost folded
            new(1200, "Code", $"Code.exe \"{vsCodeFolder}\"", @"C:\Program Files\Microsoft VS Code\Code.exe", t0, PebWorkingDirectory: vsCodeFolder, ParentPid: 100),
            new(1201, "Code", "Code.exe --type=extensionHost --inspect-port=0", @"C:\Program Files\Microsoft VS Code\Code.exe", t0, PebWorkingDirectory: vsCodeFolder, ParentPid: 1200),
            new(1202, "node", @"node.exe C:\Users\dev\.vscode\extensions\saoudrizwan.claude-dev-3.0\dist\extension.js", null, t0, PebWorkingDirectory: vsCodeFolder, ParentPid: 1201),

            // 3. Antigravity IDE (\AntigravityIDE\) vs Antigravity App (\Antigravity\) vs agy CLI
            new(1300, "Antigravity", $"Antigravity.exe \"{ideFolder}\"", @"C:\Program Files\AntigravityIDE\Antigravity.exe", t0, PebWorkingDirectory: ideFolder, ParentPid: 100),
            new(1301, "Antigravity", "Antigravity.exe --type=renderer", @"C:\Program Files\AntigravityIDE\Antigravity.exe", t0, PebWorkingDirectory: ideFolder, ParentPid: 1300),
            new(1305, "Antigravity", "Antigravity.exe", @"C:\Users\dev\AppData\Local\Programs\Antigravity\Antigravity.exe", t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1310, "powershell", "powershell.exe", null, t0, PebWorkingDirectory: agyFolder, ParentPid: 100),
            new(1311, "agy", "agy.exe", null, t0, PebWorkingDirectory: agyFolder, ParentPid: 1310),

            // 4. Claude/Codex Desktop GUI Apps vs Claude/Codex CLI
            new(1400, "Claude", "Claude.exe", @"C:\Users\dev\AppData\Local\AnthropicClaude\Claude.exe", t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1401, "Claude", "Claude.exe --type=renderer", @"C:\Users\dev\AppData\Local\AnthropicClaude\Claude.exe", t0, PebWorkingDirectory: null, ParentPid: 1400),
            new(1405, "Codex", "Codex.exe", @"C:\Users\dev\AppData\Local\Programs\Codex\Codex.exe", t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1410, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: claudeCliFolder, ParentPid: 100),
            new(1411, "claude", "claude.exe", null, t0, PebWorkingDirectory: claudeCliFolder, ParentPid: 1410),
            new(1412, "codex", "codex.exe", null, t0, PebWorkingDirectory: agyFolder, ParentPid: 1410),

            // 5. Additional Agentic Apps & Agentic CLIs
            new(1500, "ChatGPT", "ChatGPT.exe", null, t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1501, "LM Studio", "LM Studio.exe", null, t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1502, "ollama app", "ollama app.exe", null, t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1503, "Jan", "Jan.exe", null, t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1510, "ollama", "ollama.exe serve", null, t0, PebWorkingDirectory: null, ParentPid: 100),
            new(1511, "gemini", "gemini.exe", null, t0, PebWorkingDirectory: temp.Path, ParentPid: 100),
            new(1512, "opencode", "opencode.exe", null, t0, PebWorkingDirectory: temp.Path, ParentPid: 100),
            new(1513, "zed", "Zed.exe", @"C:\Program Files\Zed\Zed.exe", t0, PebWorkingDirectory: temp.Path, ParentPid: 100)
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(1513, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 55001, anthropicIp, 443)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            sockets,
            resolvedHosts,
            t0);

        // Plain Code (1100) and plain Zed (1102) must NOT appear
        Assert.DoesNotContain(snap.Agents, a => a.Pid == 1100 || a.Pid == 1101 || a.Pid == 1102);

        // IDEs
        var vsCode = Assert.Single(snap.Agents, a => a.Pid == 1200);
        Assert.Equal("Agentic IDE", vsCode.AgentArchetype);
        Assert.Equal("VS Code Agent", vsCode.Name);

        var zedAi = Assert.Single(snap.Agents, a => a.Pid == 1513);
        Assert.Equal("Agentic IDE", zedAi.AgentArchetype);
        Assert.Equal("Zed AI", zedAi.Name);

        var antiIde = Assert.Single(snap.Agents, a => a.Pid == 1300);
        Assert.Equal("Agentic IDE", antiIde.AgentArchetype);
        Assert.Equal("Antigravity IDE", antiIde.Name);

        var antiApp = Assert.Single(snap.Agents, a => a.Pid == 1305);
        Assert.Equal("Agentic App", antiApp.AgentArchetype);
        Assert.Equal("Antigravity", antiApp.Name);

        // Disambiguated CLIs vs Apps
        var agyCli = Assert.Single(snap.Agents, a => a.Pid == 1311);
        Assert.Equal("Agentic CLI", agyCli.AgentArchetype);
        Assert.Equal("Antigravity CLI", agyCli.Name);

        var claudeDesktop = Assert.Single(snap.Agents, a => a.Pid == 1400);
        Assert.Equal("Agentic App", claudeDesktop.AgentArchetype);
        Assert.Equal("Claude Desktop", claudeDesktop.Name);

        var codexDesktop = Assert.Single(snap.Agents, a => a.Pid == 1405);
        Assert.Equal("Agentic App", codexDesktop.AgentArchetype);
        Assert.Equal("Codex Desktop", codexDesktop.Name);

        var claudeCli = Assert.Single(snap.Agents, a => a.Pid == 1411);
        Assert.Equal("Agentic CLI", claudeCli.AgentArchetype);
        Assert.Equal("Claude Code", claudeCli.Name);

        var codexCli = Assert.Single(snap.Agents, a => a.Pid == 1412);
        Assert.Equal("Agentic CLI", codexCli.AgentArchetype);
        Assert.Equal("Codex CLI", codexCli.Name);

        Assert.Equal("Agentic App", Assert.Single(snap.Agents, a => a.Pid == 1500).AgentArchetype);
        Assert.Equal("Agentic App", Assert.Single(snap.Agents, a => a.Pid == 1501).AgentArchetype);
        Assert.Equal("Agentic App", Assert.Single(snap.Agents, a => a.Pid == 1502).AgentArchetype);
        Assert.Equal("Agentic App", Assert.Single(snap.Agents, a => a.Pid == 1503).AgentArchetype);
        Assert.Equal("Agentic CLI", Assert.Single(snap.Agents, a => a.Pid == 1510).AgentArchetype);
        Assert.Equal("Agentic CLI", Assert.Single(snap.Agents, a => a.Pid == 1511).AgentArchetype);
        Assert.Equal("Agentic CLI", Assert.Single(snap.Agents, a => a.Pid == 1512).AgentArchetype);
    }

    [Fact]
    public async Task AgentDiscovery_CliInsideIdeIntegratedTerminalRemainsSeparateRowWithOwnMcpAndFolder()
    {
        using var temp = new TempDirectoryScope("aegisx-ide-terminal-cli");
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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var ideWorkspace = temp.CreateSubdirectory("CursorWorkspace");
        var cliWorkspace = temp.CreateSubdirectory("TerminalSubproject");

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            new(2100, "Cursor", $"Cursor.exe \"{ideWorkspace}\"", null, t0, PebWorkingDirectory: ideWorkspace, ParentPid: 100),
            new(2101, "Cursor", "Cursor.exe --type=renderer", null, t0, PebWorkingDirectory: ideWorkspace, ParentPid: 2100),
            // Integrated terminal pwsh.exe inside Cursor running claude CLI + MCP child in a separate folder
            new(2102, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: cliWorkspace, ParentPid: 2100),
            new(2103, "claude", "claude.exe", null, t0, PebWorkingDirectory: cliWorkspace, ParentPid: 2102),
            new(2104, "node", "node npx -y blender-mcp", null, t0, PebWorkingDirectory: cliWorkspace, ParentPid: 2103)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        Assert.Equal(2, snap.Agents.Count);

        var ideRow = Assert.Single(snap.Agents, a => a.Pid == 2100);
        Assert.Equal("Agentic IDE", ideRow.AgentArchetype);
        Assert.Equal(ideWorkspace, ideRow.WorkingDirectory, ignoreCase: true);
        Assert.Equal(0, ideRow.AttachedMcpCount);

        var cliRow = Assert.Single(snap.Agents, a => a.Pid == 2103);
        Assert.Equal("Agentic CLI", cliRow.AgentArchetype);
        Assert.Equal(cliWorkspace, cliRow.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Cursor", cliRow.TerminalHost);
        Assert.Equal("pwsh", cliRow.ShellProcess);
        Assert.Equal(1, cliRow.AttachedMcpCount);
        Assert.NotNull(cliRow.AttachedMcpServers);
        Assert.Contains("blender-mcp", cliRow.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AgentDiscovery_SuppressesFalsePositiveGeminiCliFromConfigEnvAndAntigravityLineage()
    {
        using var temp = new TempDirectoryScope("aegisx-no-false-gemini");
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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var projectDir = temp.CreateSubdirectory("RealApp");
        var envWithGeminiKey = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["GEMINI_API_KEY"] = "test-redacted"
        };

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            // False-positive traps that must NEVER become "Gemini CLI":
            new(3100, "node", $"node.exe worker.js --model gemini --gemini-dir \"{Path.Combine(userProfile, ".gemini", "settings.json")}\"", null, t0, PebWorkingDirectory: projectDir, ParentPid: 100, ProjectEnvVars: envWithGeminiKey),
            new(3101, "python", "python.exe train.py --provider gemini --agent gemini", null, t0, PebWorkingDirectory: projectDir, ParentPid: 100, ProjectEnvVars: envWithGeminiKey),
            new(3102, "zed", "Zed.exe", @"C:\Program Files\Zed\Zed.exe", t0, PebWorkingDirectory: projectDir, ParentPid: 100, ProjectEnvVars: envWithGeminiKey),

            // Antigravity (agy) lineage invoking internal helper referencing gemini / .gemini -> must stay Antigravity CLI, NOT spawn "Gemini CLI"
            new(3200, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: projectDir, ParentPid: 100),
            new(3201, "agy", "agy.exe", null, t0, PebWorkingDirectory: projectDir, ParentPid: 3200, ProjectEnvVars: envWithGeminiKey),
            new(3202, "node", @"node.exe C:\Users\dev\.gemini\antigravity\bin\gemini.js --model gemini", null, t0, PebWorkingDirectory: projectDir, ParentPid: 3201),

            // Genuine explicit Gemini CLI entrypoints:
            new(3300, "cmd", "cmd.exe /c gemini.cmd", null, t0, PebWorkingDirectory: projectDir, ParentPid: 100),
            new(3301, "node", "node.exe npx -y @google/gemini-cli", null, t0, PebWorkingDirectory: temp.CreateSubdirectory("GeminiApp2"), ParentPid: 100)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        Assert.DoesNotContain(snap.Agents, a => a.Pid is 3100 or 3101 or 3102 or 3202);
        var agyRow = Assert.Single(snap.Agents, a => a.Pid == 3201);
        Assert.Equal("Antigravity CLI", agyRow.Name);

        var geminiCmd = Assert.Single(snap.Agents, a => a.Pid == 3300);
        Assert.Equal("Gemini CLI", geminiCmd.Name);
        Assert.Equal("Agentic CLI", geminiCmd.AgentArchetype);

        var geminiNpm = Assert.Single(snap.Agents, a => a.Pid == 3301);
        Assert.Equal("Gemini CLI", geminiNpm.Name);
        Assert.Equal("Agentic CLI", geminiNpm.AgentArchetype);
    }

    [Fact]
    public async Task DesktopAppTaskTracker_DetectsSelectedProjectAndInnerAgentAcrossAppsAndUpdatesLive()
    {
        using var temp = new TempDirectoryScope("aegisx-desktop-task-tracker");
        var claudeSessionsDir = temp.CreateSubdirectory("claude-sessions");
        var codexSessionsDir = temp.CreateSubdirectory("codex-sessions");
        var antiStorageDir = temp.CreateSubdirectory("antigravity-storage");

        var projectOne = temp.CreateSubdirectory("ProjectOne");
        var projectTwo = temp.CreateSubdirectory("ProjectTwo");
        var codexProject = temp.CreateSubdirectory("CodexProject");
        var antiProject = temp.CreateSubdirectory("AntigravityMgrProject");
        var childTaskProject = temp.CreateSubdirectory("CoworkChildProject");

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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        using var tracker = new DesktopAppTaskTracker(
        [
            new DesktopAppTaskTracker.WatchedRootSpec(DesktopAppTaskTracker.AppKindClaudeDesktop, claudeSessionsDir),
            new DesktopAppTaskTracker.WatchedRootSpec(DesktopAppTaskTracker.AppKindCodexDesktop, codexSessionsDir),
            new DesktopAppTaskTracker.WatchedRootSpec(DesktopAppTaskTracker.AppKindAntigravityApp, antiStorageDir)
        ]);

        var watcherFired = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        tracker.TaskStateChanged += () => watcherFired.TrySetResult(true);

        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, taskTracker: tracker);

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var claudeSessionFile = Path.Combine(claudeSessionsDir, "session-1.json");
        await File.WriteAllTextAsync(claudeSessionFile, $$"""
        {
          "sessionId": "s-1",
          "cwd": {{System.Text.Json.JsonSerializer.Serialize(projectOne)}},
          "title": "Refactor auth module"
        }
        """);

        // Also test invalid bare %USERPROFILE% in codex older file ignored in favor of valid project file
        var codexDayDir = Directory.CreateDirectory(Path.Combine(codexSessionsDir, "2026", "12", "07")).FullName;
        var codexFile = Path.Combine(codexDayDir, "rollout-1.jsonl");
        await File.WriteAllTextAsync(codexFile,
            System.Text.Json.JsonSerializer.Serialize(new { type = "session_meta", payload = new { cwd = codexProject, summary = "Generate tests" } }) + Environment.NewLine);

        var antiWsDir = Directory.CreateDirectory(Path.Combine(antiStorageDir, "ws1")).FullName;
        var antiUri = new Uri(antiProject).AbsoluteUri;
        await File.WriteAllTextAsync(Path.Combine(antiWsDir, "workspace.json"), $$"""
        {
          "folder": {{System.Text.Json.JsonSerializer.Serialize(antiUri)}}
        }
        """);

        // Confirm FileSystemWatcher raises TaskStateChanged within < 150 ms
        var completed = await Task.WhenAny(watcherFired.Task, Task.Delay(500));
        Assert.Same(watcherFired.Task, completed);

        var t0 = DateTimeOffset.UtcNow;
        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            new(4100, "Claude", "Claude.exe", @"C:\Users\dev\AppData\Local\AnthropicClaude\Claude.exe", t0.AddSeconds(-5), PebWorkingDirectory: userProfile, ParentPid: 100),
            new(4200, "Codex", "Codex.exe", @"C:\Users\dev\AppData\Local\Programs\Codex\Codex.exe", t0.AddSeconds(-5), PebWorkingDirectory: userProfile, ParentPid: 100),
            new(4300, "Antigravity", "Antigravity.exe", @"C:\Users\dev\AppData\Local\Programs\Antigravity\Antigravity.exe", t0.AddSeconds(-5), PebWorkingDirectory: userProfile, ParentPid: 100),
            // Inner Cowork/Code subprocess spawned under a second Claude Desktop instance -> folds into desktop app row cleanly
            new(4400, "Claude", "Claude.exe", @"C:\Users\dev\AppData\Local\AnthropicClaude\Claude.exe", t0.AddSeconds(-5), PebWorkingDirectory: userProfile, ParentPid: 100),
            new(4401, "claude", "claude.exe --cowork", null, t0, PebWorkingDirectory: childTaskProject, ParentPid: 4400)
        };

        var snap1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            new[] { samples[0], samples[1], samples[2] },
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        Assert.Equal(3, snap1.Agents.Count);

        var claudeRow = Assert.Single(snap1.Agents, a => a.Pid == 4100);
        Assert.Equal("Agentic App", claudeRow.AgentArchetype);
        Assert.Equal("Claude Desktop", claudeRow.HostAppName);
        Assert.Equal("Claude Code", claudeRow.InnerTaskAgent);
        Assert.Equal("Refactor auth module", claudeRow.ActiveTaskName);
        Assert.Equal(projectOne, claudeRow.WorkingDirectory, ignoreCase: true);

        var codexRow = Assert.Single(snap1.Agents, a => a.Pid == 4200);
        Assert.Equal("Agentic App", codexRow.AgentArchetype);
        Assert.Equal("Codex Desktop", codexRow.HostAppName);
        Assert.Equal("Codex", codexRow.InnerTaskAgent);
        Assert.Equal(codexProject, codexRow.WorkingDirectory, ignoreCase: true);

        var antiRow = Assert.Single(snap1.Agents, a => a.Pid == 4300);
        Assert.Equal("Agentic App", antiRow.AgentArchetype);
        Assert.Equal("Antigravity", antiRow.HostAppName);
        Assert.Equal("Antigravity Agent", antiRow.InnerTaskAgent);
        Assert.Equal(antiProject, antiRow.WorkingDirectory, ignoreCase: true);

        // Now verify switching folders inside Claude Desktop emits agent.updated with new ProjectPath & Claude Cowork mode
        DetectedAgentDto? updatedEvent = null;
        discovery.AgentUpdated += dto => { if (dto.Pid == 4100) updatedEvent = dto; };

        await File.WriteAllTextAsync(claudeSessionFile, $$"""
        {
          "sessionId": "s-2",
          "mode": "cowork",
          "cwd": {{System.Text.Json.JsonSerializer.Serialize(projectTwo)}},
          "title": "Cowork doc edit"
        }
        """);
        File.SetLastWriteTimeUtc(claudeSessionFile, DateTime.UtcNow.AddSeconds(1));

        // Give FileSystemWatcher debounce (25ms) a brief moment to mark dirty & re-scan
        await Task.Delay(80);

        var snap2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            new[] { samples[0], samples[1], samples[2] },
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0.AddMilliseconds(100));

        var claudeUpdated = Assert.Single(snap2.Agents, a => a.Pid == 4100);
        Assert.Equal(projectTwo, claudeUpdated.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Claude Cowork", claudeUpdated.InnerTaskAgent);
        Assert.NotNull(updatedEvent);
        Assert.Equal(projectTwo, updatedEvent!.WorkingDirectory, ignoreCase: true);

        // Also confirm direct child task subprocess (PID 4401) folds into Desktop App (PID 4400) rather than leaking extra row
        var trackerEmpty = new DesktopAppTaskTracker(Array.Empty<DesktopAppTaskTracker.WatchedRootSpec>());
        using var childDiscovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, taskTracker: trackerEmpty);
        var snapChild = childDiscovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            new[] { samples[3], samples[4] },
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);
        var childFoldedRow = Assert.Single(snapChild.Agents);
        Assert.Equal(4400, childFoldedRow.Pid);
        Assert.Equal("Claude Cowork", childFoldedRow.InnerTaskAgent);
        Assert.Equal(childTaskProject, childFoldedRow.WorkingDirectory, ignoreCase: true);
    }

    [Fact]
    public async Task AgentDiscovery_DetachedVendorHelpersFoldIntoPrimaryOrSuppressAndPoisonedPathsBlockAcrossAllTiers()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // Poisoned-path firewall across all dot-segments & upward climbing
        Assert.True(ProjectAttributionEngine.IsPoisonedOrNonProjectPath(Path.Combine(userProfile, ".gemini", "antigravity")));
        Assert.True(ProjectAttributionEngine.IsPoisonedOrNonProjectPath(@"F:\AnyWork\.claude\cache"));
        Assert.True(ProjectAttributionEngine.IsPoisonedOrNonProjectPath(@"D:\Repo\.codex\sessions"));
        Assert.True(ProjectAttributionEngine.IsPoisonedOrNonProjectPath(Path.Combine(userProfile, ".config")));
        Assert.True(ProjectAttributionEngine.IsPoisonedOrNonProjectPath(Path.Combine(userProfile, ".local")));
        Assert.True(ProjectAttributionEngine.IsPoisonedOrNonProjectPath(Path.Combine(userProfile, ".cache")));
        Assert.Null(ProjectAttributionEngine.ClimbToProjectRoot(Path.Combine(userProfile, ".gemini", "skills"), Array.Empty<ProjectWorkspace>()));

        using var temp = new TempDirectoryScope("aegisx-generalized-folding");
        var shellRepo = temp.CreateSubdirectory("ShellRepo");
        var genericArgRepo = temp.CreateSubdirectory("GenericPositionalRepo");
        var claudeSessionsDir = temp.CreateSubdirectory("claude-sessions");
        var claudeAppRepo = temp.CreateSubdirectory("ClaudeAppRepo");
        temp.CreateFile(Path.Combine("ShellRepo", "package.json"), "{\"name\":\"shell-repo\"}");
        temp.CreateFile(Path.Combine("GenericPositionalRepo", "package.json"), "{\"name\":\"generic-repo\"}");
        temp.CreateFile(Path.Combine("ClaudeAppRepo", "package.json"), "{\"name\":\"claude-app-repo\"}");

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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        await File.WriteAllTextAsync(Path.Combine(claudeSessionsDir, "s1.json"), System.Text.Json.JsonSerializer.Serialize(new
        {
            cwd = claudeAppRepo,
            title = "Build feature"
        }));

        using var tracker = new DesktopAppTaskTracker(
        [
            new DesktopAppTaskTracker.WatchedRootSpec(DesktopAppTaskTracker.AppKindClaudeDesktop, claudeSessionsDir)
        ]);
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, taskTracker: tracker);

        var t0 = DateTimeOffset.UtcNow;
        var googleIp = IPAddress.Parse("142.250.190.46");
        var anthropicIp = IPAddress.Parse("160.79.104.10");
        var openAiIp = IPAddress.Parse("104.18.7.192");
        var resolvedHosts = new Dictionary<IPAddress, string>
        {
            [googleIp] = "generativelanguage.googleapis.com",
            [anthropicIp] = "api.anthropic.com",
            [openAiIp] = "api.openai.com"
        };

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            // 1. Antigravity primary CLI in ShellRepo (shell CWD beats generic positional arg GenericPositionalRepo)
            new(5100, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: shellRepo, ParentPid: 100),
            new(5101, "agy", $"agy.exe \"{genericArgRepo}\"", null, t0, PebWorkingDirectory: userProfile, ParentPid: 5100),

            // 2. Detached Antigravity/Google language_server helper (ParentPid=1 orphaned!) with neutral %USERPROFILE% + Google Cloud socket
            //    -> MUST fold into active Antigravity CLI row (5101), merging ChildPids rather than spawning a second row!
            new(5102, "language_server_windows_x64",
                "language_server_windows_x64.exe",
                Path.Combine(userProfile, ".gemini", "antigravity", "bin", "language_server_windows_x64.exe"),
                t0, PebWorkingDirectory: userProfile, ParentPid: 1),

            // 3. Claude Desktop with session folder claudeAppRepo + detached headless child claude worker (ParentPid=1) in same folder
            //    -> MUST deduplicate into single Claude Desktop row (5200)!
            new(5200, "Claude", "Claude.exe", @"C:\Users\dev\AppData\Local\AnthropicClaude\Claude.exe", t0.AddSeconds(-2), PebWorkingDirectory: userProfile, ParentPid: 100),
            new(5201, "claude", "claude.exe", null, t0, PebWorkingDirectory: claudeAppRepo, ParentPid: 1),
            // Detached internal helper under .claude\ with neutral CWD -> folds into Claude Desktop!
            new(5202, "node", $"node.exe \"{Path.Combine(userProfile, ".claude", "internal", "worker.js")}\"", null, t0, PebWorkingDirectory: userProfile, ParentPid: 1),

            // 4. Orphaned internal helper with NO active OpenAI primary agent and poisoned CWD -> MUST be suppressed!
            new(5300, "node", $"node.exe \"{Path.Combine(userProfile, ".codex", "internal", "rpc-worker.js")}\"", null, t0, PebWorkingDirectory: userProfile, ParentPid: 1),

            // 5. Plain JetBrains IDE (idea64.exe) vs AI-enabled JetBrains IDE (pycharm64.exe with jetbrains-ai)
            new(5400, "idea64", "idea64.exe", null, t0, PebWorkingDirectory: shellRepo, ParentPid: 100),
            new(5401, "pycharm64", "pycharm64.exe", null, t0, PebWorkingDirectory: temp.CreateSubdirectory("PyRepo"), ParentPid: 100),
            new(5402, "node", "node.exe jetbrains-ai-assistant", null, t0, PebWorkingDirectory: temp.Path, ParentPid: 5401)
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(5102, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 56001, googleIp, 443),
            new(5202, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 56002, anthropicIp, 443),
            new(5300, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 56003, openAiIp, 443)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            sockets,
            resolvedHosts,
            t0);

        // Plain IntelliJ (5400) & orphaned OpenAI internal helper (5300) must NOT appear; detached workers (5102, 5201, 5202) fold cleanly
        Assert.Equal(3, snap.Agents.Count);
        Assert.DoesNotContain(snap.Agents, a => a.Pid is 5102 or 5201 or 5202 or 5300 or 5400);

        // Shell CWD wins over generic positional arg, and detached language_server folds into Antigravity CLI
        var agyRow = Assert.Single(snap.Agents, a => a.Pid == 5101);
        Assert.Equal("Agentic CLI", agyRow.AgentArchetype);
        Assert.Equal(shellRepo, agyRow.WorkingDirectory, ignoreCase: true);
        Assert.Equal("Shell CWD", agyRow.AttributionSource);
        Assert.Contains(5102, agyRow.ChildPids ?? []);

        // Desktop app inner task + detached worker deduplicate into 1 Agentic App row
        var claudeRow = Assert.Single(snap.Agents, a => a.Pid == 5200);
        Assert.Equal("Agentic App", claudeRow.AgentArchetype);
        Assert.Equal("Claude Desktop", claudeRow.HostAppName);
        Assert.Equal("Claude Code", claudeRow.InnerTaskAgent);
        Assert.Equal(claudeAppRepo, claudeRow.WorkingDirectory, ignoreCase: true);
        Assert.Contains(5201, claudeRow.ChildPids ?? []);
        Assert.Contains(5202, claudeRow.ChildPids ?? []);

        // AI-enabled JetBrains PyCharm promotes to Agentic IDE
        var pyCharm = Assert.Single(snap.Agents, a => a.Pid == 5401);
        Assert.Equal("Agentic IDE", pyCharm.AgentArchetype);
        Assert.Equal("PyCharm", pyCharm.Name);
    }

    [Fact]
    public async Task AgentDiscovery_DotFolderGeminiClaudeCodexHelpersFoldIntoPrimaryAndKeepZeroNoWorkspaceLeaks()
    {
        using var temp = new TempDirectoryScope("aegisx-dot-helper-regression");
        var winuiRepo = temp.CreateSubdirectory("winui3");
        temp.CreateFile(Path.Combine("winui3", "AegisX.sln"), "");
        var claudeRepo = temp.CreateSubdirectory("ClaudeRepo");
        temp.CreateFile(Path.Combine("ClaudeRepo", "package.json"), "{}");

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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var t0 = DateTimeOffset.UtcNow;
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var geminiIp = IPAddress.Parse("142.250.190.78");
        var anthropicIp = IPAddress.Parse("160.79.104.10");
        var openAiIp = IPAddress.Parse("104.18.7.192");
        var resolvedHosts = new Dictionary<IPAddress, string>
        {
            [geminiIp] = "generativelanguage.googleapis.com",
            [anthropicIp] = "api.anthropic.com",
            [openAiIp] = "api.openai.com"
        };

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            // Real Antigravity CLI session in winui3
            new(6100, "windowsterminal", "WindowsTerminal.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 100),
            new(6101, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: winuiRepo, ParentPid: 6100),
            new(6102, "agy", "agy.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 6101),

            // Exact PID 19236 failure mode: detached dot-folder/AppData helpers with Process CWD = C:\Users\<user> and Google Gemini socket
            new(19236, "gemini", "gemini.exe",
                Path.Combine(userProfile, ".gemini", "antigravity", "bin", "gemini.exe"),
                t0, PebWorkingDirectory: userProfile, ParentPid: 1),
            new(19237, "language_server_windows_x64", "language_server_windows_x64.exe",
                Path.Combine(userProfile, ".gemini", "antigravity", "bin", "language_server_windows_x64.exe"),
                t0, PebWorkingDirectory: userProfile, ParentPid: 1),
            new(19238, "gemini-lsp", "gemini-lsp.exe",
                Path.Combine(userProfile, "AppData", "Roaming", "antigravity", "gemini-lsp.exe"),
                t0, PebWorkingDirectory: userProfile, ParentPid: 1),

            // Real terminal Claude CLI launched at bare %USERPROFILE% before `cd` (must remain visible via shell lineage!)
            new(6200, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 6100),
            new(6201, "claude", "claude.exe", null, t0, PebWorkingDirectory: userProfile, ParentPid: 6200),
            // Detached \.claude helper merges into active Claude Code primary without creating duplicate row
            new(6202, "claude-worker", "claude-worker.exe",
                Path.Combine(userProfile, ".claude", "bin", "claude-worker.exe"),
                t0, PebWorkingDirectory: userProfile, ParentPid: 1),

            // Detached \.codex helper with NO active Codex primary and no workspace -> suppressed!
            new(6300, "codex-broker", "codex-broker.exe",
                Path.Combine(userProfile, ".codex", "bin", "codex-broker.exe"),
                t0, PebWorkingDirectory: userProfile, ParentPid: 1),

            // Un-attributed background script with socket only (WorkingDirectory == null, Shell == null) -> suppressed!
            new(6400, "node", "node.exe some-background-sync.js", null, t0, PebWorkingDirectory: userProfile, ParentPid: 1)
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(19236, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 57001, geminiIp, 443),
            new(19237, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 57002, geminiIp, 443),
            new(19238, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 57003, geminiIp, 443),
            new(6202, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 57004, anthropicIp, 443),
            new(6300, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 57005, openAiIp, 443),
            new(6400, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 57006, openAiIp, 443)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            sockets,
            resolvedHosts,
            t0);

        // Only 2 real primary rows: Antigravity CLI (in winui3) + terminal-launched Claude Code; ZERO Gemini CLI / helper leaks!
        Assert.Equal(2, snap.Agents.Count);
        Assert.DoesNotContain(snap.Agents, a => a.Name.Contains("Gemini CLI", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(snap.Agents, a => a.Pid is 19236 or 19237 or 19238 or 6202 or 6300 or 6400);

        var agyRow = Assert.Single(snap.Agents, a => a.Pid == 6102);
        Assert.Equal("Antigravity CLI", agyRow.Name);
        Assert.Equal(winuiRepo, agyRow.WorkingDirectory, ignoreCase: true); // Primary winui3 folder strictly preserved!
        Assert.Contains("Google Gemini", agyRow.CloudProvider ?? string.Empty);
        Assert.Contains(19236, agyRow.ChildPids ?? []);
        Assert.Contains(19237, agyRow.ChildPids ?? []);
        Assert.Contains(19238, agyRow.ChildPids ?? []);

        var claudeRow = Assert.Single(snap.Agents, a => a.Pid == 6201);
        Assert.Equal("Claude Code", claudeRow.Name);
        Assert.Equal("pwsh", claudeRow.ShellProcess);
        Assert.Contains(6202, claudeRow.ChildPids ?? []);
    }

    [Fact]
    public void PeSubsystemReader_ReadsPeHeaderGuiVsCuiAndSquirrelFallback()
    {
        using var temp = new TempDirectoryScope("aegisx-pe-subsystem");
        var guiExe = Path.Combine(temp.Path, "GeminiGui.exe");
        var cuiExe = Path.Combine(temp.Path, "gemini-cli.exe");

        WriteMinimalPeExecutable(guiExe, subsystem: 2);
        WriteMinimalPeExecutable(cuiExe, subsystem: 3);

        var reader = new AegisX.Daemon.Native.PeSubsystemReader();
        Assert.Equal(AegisX.Daemon.Native.PeSubsystemKind.WindowsGui, reader.Inspect(guiExe));
        Assert.Equal(AegisX.Daemon.Native.PeSubsystemKind.WindowsCui, reader.Inspect(cuiExe));
        Assert.Equal(AegisX.Daemon.Native.PeSubsystemKind.WindowsGui,
            reader.Inspect(@"C:\Users\abhay\AppData\Local\Google\Gemini\app-1.24.1\Gemini.exe"));
        Assert.Equal(AegisX.Daemon.Native.PeSubsystemKind.WindowsGui,
            reader.Inspect(@"C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.0.0\ChatGPT.exe"));
        Assert.Equal(AegisX.Daemon.Native.PeSubsystemKind.WindowsCui,
            reader.Inspect(@"C:\Users\abhay\AppData\Roaming\npm\gemini.cmd"));
    }

    [Fact]
    public async Task AgentDiscovery_SubsystemGateSuppressesPassiveGeminiGuiAndDisambiguatesGuiVsCui()
    {
        using var temp = new TempDirectoryScope("aegisx-subsystem-gate");
        var cliGeminiRepo = temp.CreateSubdirectory("GeminiCliRepo");
        var cliClaudeRepo = temp.CreateSubdirectory("ClaudeCliRepo");
        temp.CreateFile(Path.Combine("GeminiCliRepo", "package.json"), "{}");
        temp.CreateFile(Path.Combine("ClaudeCliRepo", "package.json"), "{}");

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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var guiExePath = Path.Combine(temp.Path, "CustomGuiGemini.exe");
        var claudeGuiPath = Path.Combine(temp.Path, "ClaudeDesktop.exe");
        var geminiCliPath = Path.Combine(temp.Path, "gemini-console.exe");
        var claudeCliPath = Path.Combine(temp.Path, "claude-console.exe");

        WriteMinimalPeExecutable(guiExePath, subsystem: 2);
        WriteMinimalPeExecutable(claudeGuiPath, subsystem: 2);
        WriteMinimalPeExecutable(geminiCliPath, subsystem: 3);
        WriteMinimalPeExecutable(claudeCliPath, subsystem: 3);

        var subsystemInspector = new Func<string?, AegisX.Daemon.Native.PeSubsystemKind>(path =>
        {
            if (string.IsNullOrWhiteSpace(path)) return AegisX.Daemon.Native.PeSubsystemKind.Unknown;
            if (path.Contains("app-1.24.1\\Gemini.exe", StringComparison.OrdinalIgnoreCase) ||
                path.Contains("app-1.0.0\\Claude.exe", StringComparison.OrdinalIgnoreCase) ||
                path.Contains("CustomGuiGemini.exe", StringComparison.OrdinalIgnoreCase) ||
                path.Contains("ClaudeDesktop.exe", StringComparison.OrdinalIgnoreCase))
            {
                return AegisX.Daemon.Native.PeSubsystemKind.WindowsGui;
            }
            if (path.Contains("gemini", StringComparison.OrdinalIgnoreCase) ||
                path.Contains("claude", StringComparison.OrdinalIgnoreCase))
            {
                return AegisX.Daemon.Native.PeSubsystemKind.WindowsCui;
            }
            return AegisX.Daemon.Native.PeSubsystemKind.Unknown;
        });

        using var discovery = new AgentDiscoveryService(
            proxyRepo,
            store,
            NullLogger<AgentDiscoveryService>.Instance,
            subsystemInspector: subsystemInspector);

        var t0 = DateTimeOffset.UtcNow;
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var geminiIp = IPAddress.Parse("142.250.190.78");
        var resolvedHosts = new Dictionary<IPAddress, string>
        {
            [geminiIp] = "generativelanguage.googleapis.com"
        };

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            // 1. Live Google Gemini desktop GUI wrapper (passive chat app with no shell, no MCP, no workspace) + renderer helper -> MUST produce 0 rows!
            new(7100, "Gemini", "Gemini.exe",
                @"C:\Users\abhay\AppData\Local\Google\Gemini\app-1.24.1\Gemini.exe",
                t0, PebWorkingDirectory: userProfile, ParentPid: 100),
            new(7101, "Gemini", "Gemini.exe --type=renderer",
                @"C:\Users\abhay\AppData\Local\Google\Gemini\app-1.24.1\Gemini.exe",
                t0, PebWorkingDirectory: userProfile, ParentPid: 7100),

            // 2. Arbitrary named Gemini WindowsGui PE binary with no workspace/MCP -> also NEVER classified as Gemini CLI, suppressed!
            new(7102, "gemini", "gemini.exe", guiExePath, t0, PebWorkingDirectory: userProfile, ParentPid: 100),

            // 3. Real Claude Desktop WindowsGui PE binary -> Classified as Agentic App ("Claude Desktop")
            new(7200, "claude", "Claude.exe",
                @"C:\Users\abhay\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe",
                t0, PebWorkingDirectory: userProfile, ParentPid: 100),

            // 4. Real console CLI binaries (WindowsCui) in terminals -> Classified as Agentic CLI
            new(7300, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: cliGeminiRepo, ParentPid: 100),
            new(7301, "gemini", "gemini.exe", geminiCliPath, t0, PebWorkingDirectory: cliGeminiRepo, ParentPid: 7300),
            new(7310, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: cliClaudeRepo, ParentPid: 100),
            new(7311, "claude", "claude.exe", claudeCliPath, t0, PebWorkingDirectory: cliClaudeRepo, ParentPid: 7310)
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(7100, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 58001, geminiIp, 443),
            new(7102, AegisX.Daemon.Native.TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 58002, geminiIp, 443)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            sockets,
            resolvedHosts,
            t0);

        Assert.Equal(3, snap.Agents.Count);
        Assert.DoesNotContain(snap.Agents, a => a.Pid is 7100 or 7101 or 7102);

        var claudeApp = Assert.Single(snap.Agents, a => a.Pid == 7200);
        Assert.Equal("Agentic App", claudeApp.AgentArchetype);
        Assert.Equal("Claude Desktop", claudeApp.Name);

        var geminiCli = Assert.Single(snap.Agents, a => a.Pid == 7301);
        Assert.Equal("Agentic CLI", geminiCli.AgentArchetype);
        Assert.Equal("Gemini CLI", geminiCli.Name);
        Assert.Equal(cliGeminiRepo, geminiCli.WorkingDirectory, ignoreCase: true);

        var claudeCli = Assert.Single(snap.Agents, a => a.Pid == 7311);
        Assert.Equal("Agentic CLI", claudeCli.AgentArchetype);
        Assert.Equal("Claude Code", claudeCli.Name);
        Assert.Equal(cliClaudeRepo, claudeCli.WorkingDirectory, ignoreCase: true);
    }

    private static void WriteMinimalPeExecutable(string filePath, ushort subsystem)
    {
        var bytes = new byte[0x120];
        // DOS header: 'MZ' + e_lfanew = 0x80 at offset 0x3C
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        BitConverter.GetBytes(0x80u).CopyTo(bytes, 0x3C);

        // PE signature 'PE\0\0' at 0x80
        bytes[0x80] = (byte)'P';
        bytes[0x81] = (byte)'E';

        // OptionalHeader starts at 0x80 + 24 = 0x98: Magic = PE32+ (0x020B), Subsystem at +0x44 = 0xDC
        BitConverter.GetBytes((ushort)0x020B).CopyTo(bytes, 0x98);
        BitConverter.GetBytes(subsystem).CopyTo(bytes, 0x98 + 0x44);

        File.WriteAllBytes(filePath, bytes);
    }

    private sealed class CapturingLogger<T> : Microsoft.Extensions.Logging.ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Add($"{logLevel}: {formatter(state, exception)} {(exception is null ? "" : exception.ToString())}");
    }

    [Fact]
    public void ProcessControlNative_ProtectsShellsAndCurrentDaemonProcess()
    {
        var native = new ProcessControlNative(NullLogger<ProcessControlNative>.Instance);

        Assert.True(native.IsProtectedProcess(Environment.ProcessId));
        Assert.True(native.IsProtectedProcess(12345, "pwsh.exe"));
        Assert.True(native.IsProtectedProcess(12346, "powershell"));
        Assert.True(native.IsProtectedProcess(12347, "WindowsTerminal.exe"));
        Assert.True(native.IsProtectedProcess(12348, "cmd.exe"));
        Assert.True(native.IsProtectedProcess(12349, "OpenConsole.exe"));
        Assert.True(native.IsProtectedProcess(12350, "conhost.exe"));
        Assert.True(native.IsProtectedProcess(12351, "AegisX.Daemon.exe"));
        Assert.True(native.IsProtectedProcess(12352, "AegisX.exe"));

        Assert.False(native.IsProtectedProcess(12353, "claude.exe"));
        Assert.False(native.IsProtectedProcess(12354, "codex.exe"));
        Assert.False(native.SuspendProcess(Environment.ProcessId));
        Assert.False(native.WriteTerminalErrorAndTerminate(Environment.ProcessId, null, "should never touch self"));
    }

    [Fact]
    public async Task CliExecutionGuardService_BlockAndAskUserModes_EnforceSweepInheritanceAndPersistence()
    {
        using var temp = new TempDirectoryScope("aegisx-cliguard-test");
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

        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var discovery = new FakeDiscoveryService();
        var t0 = new DateTimeOffset(2026, 12, 7, 18, 0, 0, TimeSpan.Zero);

        // Configure synthetic process tree: Shell(500 pwsh protected) -> ExistingCli(8001 claude), NewCli(8002 codex) -> ChildMcp(8003 node), SiblingCli(8004 gemini)
        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-10), isProtected: true);
        controller.SetProcess(8001, "claude", 500, t0.AddMinutes(-1), isProtected: false);
        controller.SetProcess(8002, "codex", 500, t0, isProtected: false);
        controller.SetProcess(8003, "node", 8002, t0.AddSeconds(2), isProtected: false);
        controller.SetProcess(8004, "gemini", 500, t0.AddSeconds(5), isProtected: false);
        controller.SetProcess(8005, "Claude Desktop", 100, t0.AddMinutes(-5), isProtected: false);

        var existingCli = new DetectedAgentDto(
            "detected-8001-claude", "Claude Code", "claude", 8001, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoA", "claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);

        var desktopApp = new DetectedAgentDto(
            "detected-8005-claude-desktop", "Claude Desktop", "Claude.exe", 8005, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoB", "Claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic App");

        discovery.SetSnapshot([existingCli, desktopApp]);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster);
        await guard.InitializeAsync();
        Assert.Equal(CliExecutionMode.Allow, guard.CurrentMode);

        // 1. Switch Allow -> AskUser: pre-existing CLI (8001) is suspended and emits IsAlreadyRunning = true; approving resumes it.
        await guard.SetModeAsync(CliExecutionMode.AskUser);
        Assert.Contains(8001, controller.SuspendedPids);
        Assert.DoesNotContain(8005, controller.SuspendedPids);
        var existingPrompt = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload));
        Assert.Equal(8001, existingPrompt.Pid);
        Assert.True(existingPrompt.IsAlreadyRunning);
        Assert.True((await guard.DecidePendingAsync(new CliApprovalDecisionRequest(existingPrompt.RequestId, Allow: true))).Ok);
        Assert.Contains(8001, controller.ResumedPids);

        var newCodex = new DetectedAgentDto(
            "detected-8002-codex", "Codex CLI", "codex", 8002, AgentRuntimeKind.Cloud,
            "OpenAI", null, [], [], @"C:\RepoB", "codex.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        discovery.SetSnapshot([existingCli, newCodex, desktopApp]);

        await guard.EvaluateDiscoveredAgentsAsync(discovery.GetCachedSnapshot().Agents);
        Assert.Contains(8002, controller.SuspendedPids);

        var requestedPrompt = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .Last();
        Assert.Equal(8002, requestedPrompt.Pid);
        Assert.False(requestedPrompt.IsAlreadyRunning);
        Assert.Equal(500, requestedPrompt.ShellPid);

        // 2. User approves 8002 -> resumes 8002, and child 8003 inherits approval automatically without another prompt.
        var allowAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(requestedPrompt.RequestId, Allow: true));
        Assert.True(allowAck.Ok);
        Assert.Contains(8002, controller.ResumedPids);

        var codexChild = new DetectedAgentDto(
            "detected-8003-codex-child", "Codex CLI", "node", 8003, AgentRuntimeKind.Cloud,
            "OpenAI", null, [], [], @"C:\RepoB", "node.exe codex-mcp", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([existingCli, newCodex, codexChild, desktopApp]);
        Assert.Equal(2, broadcaster.Events.Count(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested));

        // 3. Sibling CLI 8004 under same protected pwsh shell (500) must NOT inherit 8002's approval; denying 8004 terminates with message.
        var siblingGemini = new DetectedAgentDto(
            "detected-8004-gemini", "Gemini CLI", "gemini", 8004, AgentRuntimeKind.Cloud,
            "Google Gemini", null, [], [], @"C:\RepoC", "gemini.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([existingCli, newCodex, siblingGemini, desktopApp]);

        var geminiPrompt = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .Last();
        Assert.Equal(8004, geminiPrompt.Pid);

        var denyAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(geminiPrompt.RequestId, Allow: false));
        Assert.True(denyAck.Ok);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8004 && w.ShellPid == 500 && w.Message.Contains("was denied by user.", StringComparison.Ordinal));
        Assert.Contains(8004, discovery.EvictedPids);

        // 4. Switch AskUser -> Block: immediately sweeps and terminates running Agentic CLI sessions (8001, 8002), leaving Agentic App (8005) & pwsh (500) intact.
        discovery.SetSnapshot([existingCli, newCodex, desktopApp]);
        await guard.SetModeAsync(CliExecutionMode.Block);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8001 && w.ShellPid == 500 && w.Message.Contains("was terminated by AegisX policy.", StringComparison.Ordinal));
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8002 && w.ShellPid == 500 && w.Message.Contains("was terminated by AegisX policy.", StringComparison.Ordinal));
        Assert.DoesNotContain(controller.WrittenTerminations, w => w.Pid == 8005 || w.Pid == 500);

        // 5. New CLI spawn in Block mode prints block error and terminates immediately (using a second terminal ShellPid 501 outside 8001's 3s shell cooldown).
        controller.SetProcess(501, "pwsh", 100, t0.AddMinutes(-4), isProtected: true);
        controller.SetProcess(8010, "claude", 501, t0.AddMinutes(1), isProtected: false);
        var blockedNewCli = new DetectedAgentDto(
            "detected-8010-claude", "Claude Code", "claude", 8010, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoZ", "claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 501);
        await guard.EvaluateDiscoveredAgentsAsync([blockedNewCli, desktopApp]);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8010 && w.ShellPid == 501 && w.Message.Contains("is blocked by AegisX policy.", StringComparison.Ordinal));
        Assert.Contains(8010, controller.TerminatedPids);

        // 6. Verify SQLite persistence across service reload.
        var reloaded = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory);
        await reloaded.InitializeAsync();
        Assert.Equal(CliExecutionMode.Block, reloaded.CurrentMode);
    }

    [Fact]
    public async Task CliExecutionGuardService_BlockMode_StrictOneShotAcross10ConsecutiveSweepsAndChildPromotions()
    {
        var controller = new FakeProcessExecutionController();
        var discovery = new FakeDiscoveryService();
        var t0 = new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(9001, "claude", 500, t0, isProtected: false);
        controller.SetProcess(9002, "node", 9001, t0.AddMilliseconds(50), isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            discoveryService: discovery);
        await guard.SetModeAsync(CliExecutionMode.Block);

        var primaryCli = new DetectedAgentDto(
            "detected-9001-claude", "Claude Code", "claude", 9001, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\Repo", "claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 500, ChildPids: [9002]);

        var promotedChild = new DetectedAgentDto(
            "detected-9002-node", "Claude Code", "node", 9002, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\Repo", "node.exe mcp-server.js", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 500);

        // First sweep detects PID 9001 + child 9002 -> writes console error & terminates once.
        await guard.EvaluateDiscoveredAgentsAsync([primaryCli]);
        Assert.Single(controller.WrittenTerminations);

        // Next 9 consecutive 35ms sweeps (including promoted child 9002 and dying-process null CreateTimeUtc) MUST emit 0 extra console writes!
        for (int i = 0; i < 5; i++)
        {
            await guard.EvaluateDiscoveredAgentsAsync([primaryCli, promotedChild]);
        }

        // Simulate 9001 exiting (GetProcessCreateTimeUtc returns null) while promoted child 9002 lingers across scans
        controller.RemoveProcess(9001);
        for (int i = 0; i < 4; i++)
        {
            await guard.EvaluateDiscoveredAgentsAsync([primaryCli, promotedChild]);
        }

        Assert.Single(controller.WrittenTerminations);
    }

    [Fact]
    public async Task CliExecutionGuardService_SwitchToBlock_SweepsRunningAgentOnceAndSubsequentSweepsEmitZeroConsoleWrites()
    {
        var controller = new FakeProcessExecutionController();
        var discovery = new FakeDiscoveryService();
        var t0 = new DateTimeOffset(2026, 12, 8, 0, 5, 0, TimeSpan.Zero);

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(9101, "codex", 500, t0, isProtected: false);
        controller.SetProcess(9102, "node", 9101, t0.AddMilliseconds(25), isProtected: false);

        var runningCodex = new DetectedAgentDto(
            "detected-9101-codex", "Codex CLI", "codex", 9101, AgentRuntimeKind.Cloud,
            "OpenAI", null, [], [], @"C:\Repo", "codex.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 500, ChildPids: [9102]);
        discovery.SetSnapshot([runningCodex]);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            discoveryService: discovery);

        await guard.SetModeAsync(CliExecutionMode.Block);
        Assert.Single(controller.WrittenTerminations);

        // Simulate 10 subsequent discovery sweeps before/after eviction -> still strictly 1 console write total.
        for (int i = 0; i < 10; i++)
        {
            await guard.EvaluateDiscoveredAgentsAsync([runningCodex]);
        }

        Assert.Single(controller.WrittenTerminations);
    }

    private sealed class RecordingBroadcaster : IIpcEventBroadcaster
    {
        public List<(string Type, object Payload)> Events { get; } = [];

        public Task BroadcastAsync<T>(string messageType, T payload, CancellationToken ct = default)
        {
            Events.Add((messageType, payload!));
            return Task.CompletedTask;
        }
    }

    private sealed class FakeDiscoveryService : IAgentDiscoveryService
    {
        private DetectedAgentsSnapshotDto _snapshot = new([], [], DateTimeOffset.UtcNow);
        public List<int> EvictedPids { get; } = [];

        public event Action<DetectedAgentDto>? AgentStarted { add { } remove { } }
        public event Action<DetectedAgentDto>? AgentUpdated { add { } remove { } }
        public event Action<AgentExitedEvent>? AgentExited;

        public bool HasCompletedInitialScan => true;

        public void SetSnapshot(IReadOnlyList<DetectedAgentDto> agents)
            => _snapshot = new DetectedAgentsSnapshotDto(agents, [], DateTimeOffset.UtcNow);

        public DetectedAgentsSnapshotDto GetCachedSnapshot() => _snapshot;

        public Task<DetectedAgentsSnapshotDto> ScanAsync(CancellationToken ct = default) => Task.FromResult(_snapshot);

        public Task RefreshGuardedStateAsync(CancellationToken ct = default) => Task.CompletedTask;

        public void EvictTerminatedAgent(int pid)
        {
            EvictedPids.Add(pid);
            _snapshot = _snapshot with { Agents = _snapshot.Agents.Where(a => a.Pid != pid).ToList() };
            AgentExited?.Invoke(new AgentExitedEvent(pid, $"detected-{pid}", DateTimeOffset.UtcNow));
        }
    }

    [Fact]
    public async Task AgentDiscovery_GitHubCopilotCliAndBehavioralUnknownCli_ClassifiesAndBlocksInBlockModeWhileIgnoringDevTools()
    {
        using var temp = new TempDirectoryScope("aegisx-copilot-behavioral-test");
        var repoA = temp.CreateSubdirectory("RepoA");
        var repoB = temp.CreateSubdirectory("RepoB");
        var repoC = temp.CreateSubdirectory("RepoC");
        var repoD = temp.CreateSubdirectory("RepoD");
        var repoE = temp.CreateSubdirectory("RepoE");
        temp.CreateFile(Path.Combine("RepoA", "package.json"), "{\"name\":\"repo-a\"}");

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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();

        var subsystemInspector = new Func<string?, PeSubsystemKind>(path =>
        {
            if (!string.IsNullOrWhiteSpace(path) && path.EndsWith("Claude.exe", StringComparison.OrdinalIgnoreCase))
                return PeSubsystemKind.WindowsGui;
            return PeSubsystemKind.WindowsCui;
        });

        using var discovery = new AgentDiscoveryService(
            proxyRepo,
            store,
            NullLogger<AgentDiscoveryService>.Instance,
            subsystemInspector: subsystemInspector);

        var t0 = new DateTimeOffset(2026, 12, 8, 0, 30, 0, TimeSpan.Zero);
        var copilotIp = IPAddress.Parse("140.82.114.20");
        var openAiIp = IPAddress.Parse("104.18.7.192");
        var nonAiIp = IPAddress.Parse("151.101.1.69");
        var resolvedHosts = new Dictionary<IPAddress, string>
        {
            [copilotIp] = "api.githubcopilot.com",
            [openAiIp] = "api.openai.com",
            [nonAiIp] = "github.com"
        };

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var extCopilotPath = Path.Combine(userProfile, "AppData", "Local", "GitHub CLI", "extensions", "gh-copilot", "gh-copilot.exe");
        var npmCopilotPath = Path.Combine(userProfile, "AppData", "Roaming", "npm", "node_modules", "@github", "copilot", "bin", "copilot.js");

        var samples = new List<AgentDiscoveryService.ProcessSample>
        {
            // Shell hosts for isolated CLI sessions
            new(1000, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: repoA, ParentPid: 100),
            new(1001, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: repoB, ParentPid: 100),
            new(1002, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: repoC, ParentPid: 100),
            new(1003, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: repoD, ParentPid: 100),
            new(1004, "pwsh", "pwsh.exe", null, t0, PebWorkingDirectory: repoE, ParentPid: 100),

            // 1. Standalone copilot.exe
            new(1010, "copilot", "copilot.exe --banner", @"C:\Tools\copilot.exe", t0, PebWorkingDirectory: repoA, ParentPid: 1000),
            // 2. `gh.exe copilot suggest`
            new(1011, "gh", "gh.exe copilot suggest \"list files\"", @"C:\Program Files\GitHub CLI\gh.exe", t0, PebWorkingDirectory: repoB, ParentPid: 1001),
            // 3. Extension `gh-copilot.exe` in AppData\Local\GitHub CLI\extensions\gh-copilot\
            new(1012, "gh-copilot", $"\"{extCopilotPath}\" suggest \"git log\"", extCopilotPath, t0, PebWorkingDirectory: repoC, ParentPid: 1002),
            // 4. Node `@github/copilot` in AppData\Roaming\npm
            new(1013, "node", $"node.exe \"{npmCopilotPath}\"", @"C:\Program Files\nodejs\node.exe", t0, PebWorkingDirectory: repoD, ParentPid: 1003),
            // 5. Unknown custom CLI `my-custom-ai.exe` under pwsh with Cloud AI socket
            new(1014, "my-custom-ai", "my-custom-ai.exe --chat", @"C:\Dev\my-custom-ai.exe", t0, PebWorkingDirectory: repoE, ParentPid: 1004),

            // 6. Normal dev tools that MUST NEVER be flagged or blocked
            new(1020, "gh", "gh.exe pr list --state open", @"C:\Program Files\GitHub CLI\gh.exe", t0, PebWorkingDirectory: repoA, ParentPid: 1000),
            new(1021, "dotnet", "dotnet.exe test AegisX.sln", @"C:\Program Files\dotnet\dotnet.exe", t0, PebWorkingDirectory: repoA, ParentPid: 1000),
            new(1022, "git", "git.exe status", @"C:\Program Files\Git\cmd\git.exe", t0, PebWorkingDirectory: repoA, ParentPid: 1000)
        };

        var sockets = new List<AgentDiscoveryService.TcpConnectionSample>
        {
            new(1014, TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 59100, openAiIp, 443),
            new(1020, TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 59101, nonAiIp, 443),
            new(1021, TcpTableReader.TcpStateEstablished, IPAddress.Loopback, 59102, copilotIp, 443) // Excluded build tool even if telemetry/auth checks copilot host
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            samples,
            sockets,
            resolvedHosts,
            t0);

        Assert.Equal(5, snap.Agents.Count);
        Assert.DoesNotContain(snap.Agents, a => a.Pid is 1020 or 1021 or 1022);

        foreach (int expectedPid in new[] { 1010, 1011, 1012, 1013 })
        {
            var copilotRow = Assert.Single(snap.Agents, a => a.Pid == expectedPid);
            Assert.Equal("GitHub Copilot CLI", copilotRow.Name);
            Assert.Equal("Agentic CLI", copilotRow.AgentArchetype);
        }

        var customCliRow = Assert.Single(snap.Agents, a => a.Pid == 1014);
        Assert.Equal("Agentic CLI", customCliRow.AgentArchetype);
        Assert.Equal(1004, customCliRow.ShellPid);

        // Now verify CliExecutionGuardService in Block mode terminates all 5 detected CLIs (none of 1020/1021/1022).
        var controller = new FakeProcessExecutionController();
        foreach (int pid in new[] { 1000, 1001, 1002, 1003, 1004 })
        {
            controller.SetProcess(pid, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        }
        foreach (var s in samples.Where(s => s.Pid >= 1010))
        {
            controller.SetProcess(s.Pid, s.ProcessName, s.ParentPid ?? 1000, t0, isProtected: false);
        }

        var guard = new CliExecutionGuardService(controller, NullLogger<CliExecutionGuardService>.Instance);
        await guard.SetModeAsync(CliExecutionMode.Block);
        await guard.EvaluateDiscoveredAgentsAsync(snap.Agents);

        foreach (int blockedPid in new[] { 1010, 1011, 1012, 1013, 1014 })
        {
            Assert.Contains(blockedPid, controller.TerminatedPids);
        }
        Assert.DoesNotContain(1020, controller.TerminatedPids);
        Assert.DoesNotContain(1021, controller.TerminatedPids);
        Assert.DoesNotContain(1022, controller.TerminatedPids);
    }

    [Fact]
    public async Task ProcessControlNative_And_CliGuard_MaintainTuiResetSequenceAndChildPropagation()
    {
        // Verify full ConPTY / inline Ink TUI reset escape sequence is present in ProcessControlNative
        Assert.Contains("\u001b[?2026l", ProcessControlNative.TuiResetSequence, StringComparison.Ordinal);
        Assert.Contains("\u001b[?1049l", ProcessControlNative.TuiResetSequence, StringComparison.Ordinal);
        Assert.Contains("\u001b[?47l", ProcessControlNative.TuiResetSequence, StringComparison.Ordinal);
        Assert.Contains("\u001b[r", ProcessControlNative.TuiResetSequence, StringComparison.Ordinal);
        Assert.Contains("\u001b[?25h", ProcessControlNative.TuiResetSequence, StringComparison.Ordinal);
        Assert.Contains("\r\u001b[0J", ProcessControlNative.TuiResetSequence, StringComparison.Ordinal);

        // Verify CliExecutionGuardService forwards childPids to 5-arg WriteTerminalErrorAndTerminate overload
        var t0 = new DateTimeOffset(2026, 12, 8, 0, 35, 0, TimeSpan.Zero);
        var orderingController = new OrderingProcessController();
        orderingController.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        orderingController.SetProcess(9501, "copilot", 500, t0, isProtected: false);
        orderingController.SetProcess(9502, "node", 9501, t0.AddMilliseconds(20), isProtected: false);

        var guard = new CliExecutionGuardService(orderingController, NullLogger<CliExecutionGuardService>.Instance);
        await guard.SetModeAsync(CliExecutionMode.Block);

        var copilotDto = new DetectedAgentDto(
            "detected-9501-copilot", "GitHub Copilot CLI", "copilot", 9501, AgentRuntimeKind.Cloud,
            "GitHub Copilot", null, [], [], @"C:\Repo", "copilot.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 500, ChildPids: [9502]);

        await guard.EvaluateDiscoveredAgentsAsync([copilotDto]);

        Assert.Equal([
            "WriteAndTerminate5Args:target=9501;children=9502;shell=500",
            "Suspend:9502",
            "Suspend:9501",
            "ResetConsoleAndWrite:9501",
            "Terminate:9502",
            "Terminate:9501"
        ], orderingController.CallTrace);
    }

    private sealed class OrderingProcessController : IProcessExecutionController
    {
        private readonly Dictionary<int, (string Name, int ParentPid, DateTimeOffset CreateTime, bool IsProtected)> _procs = new();
        public List<string> CallTrace { get; } = [];

        public void SetProcess(int pid, string name, int parentPid, DateTimeOffset createTimeUtc, bool isProtected)
            => _procs[pid] = (name, parentPid, createTimeUtc, isProtected);

        public bool IsProtectedProcess(int pid, string? processName = null)
            => pid <= 4 || (_procs.TryGetValue(pid, out var info) && info.IsProtected);

        public bool SuspendProcess(int pid)
        {
            CallTrace.Add($"Suspend:{pid}");
            return true;
        }

        public bool ResumeProcess(int pid) => true;

        public bool TerminateProcessTree(int pid, int? fallbackShellPid = null)
        {
            CallTrace.Add($"Terminate:{pid}");
            return true;
        }

        public bool WriteTerminalErrorAndTerminate(int targetPid, int? fallbackShellPid, string message, bool terminateAfterWrite = true)
            => WriteTerminalErrorAndTerminate(targetPid, null, fallbackShellPid, message, terminateAfterWrite);

        public bool WriteTerminalErrorAndTerminate(
            int targetPid,
            IReadOnlyList<int>? childPids,
            int? fallbackShellPid,
            string message,
            bool terminateAfterWrite = true)
        {
            var childrenStr = childPids is { Count: > 0 } ? string.Join(",", childPids) : "";
            CallTrace.Add($"WriteAndTerminate5Args:target={targetPid};children={childrenStr};shell={fallbackShellPid}");
            if (childPids is not null)
            {
                foreach (var c in childPids) SuspendProcess(c);
            }
            SuspendProcess(targetPid);
            CallTrace.Add($"ResetConsoleAndWrite:{targetPid}");
            if (terminateAfterWrite)
            {
                if (childPids is not null)
                {
                    foreach (var c in childPids) TerminateProcessTree(c, fallbackShellPid);
                }
                TerminateProcessTree(targetPid, fallbackShellPid);
            }
            return true;
        }

        public DateTimeOffset? GetProcessCreateTimeUtc(int pid)
            => _procs.TryGetValue(pid, out var info) ? info.CreateTime : null;

        public int? GetParentPid(int pid)
            => _procs.TryGetValue(pid, out var info) ? info.ParentPid : null;
    }

    [Fact]
    public async Task ProjectRules_BasicRules_EnforceImmediatelySyncNonCustomizedAgentsAndPreserveCustomizedOnes()
    {
        using var temp = new TempDirectoryScope("aegisx-basic-sync");
        var wsDir = temp.CreateSubdirectory("AppRepo");
        var readmePath = temp.CreateFile(Path.Combine("AppRepo", "README.md"), "# Hello");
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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var classSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);
        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, classFolderSync: classSync);

        // 1. Register preset-free workspace (0 agents, 3 Allow Basic Rules)
        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("AppRepo", wsDir, "", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        Assert.Empty(reg.Workspace!.Agents);
        Assert.Equal(3, reg.Workspace.BasicRules!.Count);
        Assert.True(reg.Workspace.IsGuardAttached);

        // 2. Toggle Basic Rule read_file -> Block and verify unconfigured runtime agent blocks with clear message
        var blockBasic = await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            reg.Workspace.Id,
            [
                new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Block),
                new ToolPermissionDto("list_directory", "List directory", PolicyRuleDecision.Allow),
                new ToolPermissionDto("search_file", "Search file", PolicyRuleDecision.Allow)
            ]));
        Assert.True(blockBasic.Ok, blockBasic.Error);

        var blockedRead = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "call-read-1", "runtime-codex", "read_file",
            JsonSerializer.Serialize(new { path = readmePath }),
            WorkspacePath: wsDir, AgentName: "Codex CLI"));
        Assert.Equal("Block", blockedRead.Decision);
        Assert.Contains("AegisX is blocking this folder", blockedRead.Reason, StringComparison.OrdinalIgnoreCase);

        var allowedList = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "call-list-1", "runtime-codex", "list_directory",
            JsonSerializer.Serialize(new { path = wsDir }),
            WorkspacePath: wsDir, AgentName: "Codex CLI"));
        Assert.Equal("Allow", allowedList.Decision);

        // 3. Create live agent profile -> inherits BasicRules (read_file == Block, IsCustomized == false)
        var addAgent = await svc.AddAgentAsync(new AgentAddRequest(reg.Workspace.Id, "Claude Code"));
        Assert.True(addAgent.Ok, addAgent.Error);
        var agentId = addAgent.Agent!.Id;
        var inheritedRead = addAgent.Agent.Permissions.Single(p => p.Tool == "read_file");
        Assert.Equal(PolicyRuleDecision.Block, inheritedRead.Decision);
        Assert.False(inheritedRead.IsCustomized);

        // 4. Toggle BasicRule read_file -> Allow -> non-customized agent syncs to Allow immediately
        await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            reg.Workspace.Id,
            [new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Allow)]));

        var evalAfterSync = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "call-read-2", agentId, "read_file", JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal("Allow", evalAfterSync.Decision);

        // 5. Explicitly customize read_file -> Block on Claude Code (IsCustomized = true), then flip BasicRule back -> Allow:
        //    customized agent keeps Block while project BasicRule becomes Allow!
        await svc.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
            agentId,
            GuardAttached: true,
            Permissions: [new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Block, IsCustomized: true)],
            PathJailPatterns: [$"{wsDir}\\**"],
            ShellRegexPatterns: []));

        await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            reg.Workspace.Id,
            [new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Allow)]));

        var stillBlockedForClaude = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "call-read-3", agentId, "read_file", JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal("Block", stillBlockedForClaude.Decision);
    }

    [Fact]
    public async Task ProjectRules_MasterAttachGuardDetached_AllowsAll_AndClassFolderIsProtectedAgainstModification()
    {
        using var temp = new TempDirectoryScope("aegisx-attach-class");
        var wsDir = temp.CreateSubdirectory("SecRepo");
        var secretDoc = temp.CreateFile(Path.Combine("SecRepo", "notes.txt"), "notes");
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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var classSync = new WorkspaceClassFolderSyncService(NullLogger<WorkspaceClassFolderSyncService>.Instance);
        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, classFolderSync: classSync);

        var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("SecRepo", wsDir, "Copilot CLI", AttachGuard: true));
        var wsId = reg.Workspace!.Id;
        var agentId = reg.Workspace.Agents[0].Id;

        var classRulesPath = Path.Combine(wsDir, ".agent-rules", "rules.md");
        var classWriteBlocked = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "cls-write", agentId, "write_file", JsonSerializer.Serialize(new { path = classRulesPath })));
        Assert.Equal("Block", classWriteBlocked.Decision);
        Assert.Contains("AegisX protects .agent-rules/", classWriteBlocked.Reason, StringComparison.OrdinalIgnoreCase);

        // Set read_file = Block in BasicRules, then detach master Attach Guard
        await svc.UpdateWorkspaceBasicRulesAsync(new WorkspaceUpdateBasicRulesRequest(
            wsId,
            [new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Block)]));

        var detach = await svc.SetWorkspaceGuardAttachedAsync(new WorkspaceSetGuardAttachedRequest(wsId, IsGuardAttached: false));
        Assert.True(detach.Ok, detach.Error);
        Assert.False(detach.Workspace!.IsGuardAttached);
        Assert.Contains("Detached", File.ReadAllText(classRulesPath), StringComparison.OrdinalIgnoreCase);

        var allowedWhileDetached = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "detached-read", agentId, "read_file", JsonSerializer.Serialize(new { path = secretDoc })));
        Assert.Equal("Allow", allowedWhileDetached.Decision);

        // Re-attach Guard -> enforcement resumes immediately
        var reattach = await svc.SetWorkspaceGuardAttachedAsync(new WorkspaceSetGuardAttachedRequest(wsId, IsGuardAttached: true));
        Assert.True(reattach.Ok, reattach.Error);
        var blockedAgain = await policyEval.EvaluateToolCallAsync(new ToolEvaluateRequest(
            "reattached-read", agentId, "read_file", JsonSerializer.Serialize(new { path = secretDoc })));
        Assert.Equal("Block", blockedAgain.Decision);
        Assert.StartsWith("AegisX is blocking this folder", blockedAgain.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AgentDiscovery_CollapsesMcpServersInternalHelpersAndActiveProxyIntoSingleRow()
    {
        using var temp = new TempDirectoryScope("aegisx-single-row-collapse");
        var wsDir = temp.CreateSubdirectory("MyApp");
        temp.CreateFile(Path.Combine("MyApp", "AGENTS.md"), "# MyApp");
        var secondWsDir = temp.CreateSubdirectory("OtherApp");
        temp.CreateFile(Path.Combine("OtherApp", "package.json"), "{}");

        var userHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var geminiHelperExe = Path.Combine(userHome, ".gemini", "antigravity", "bin", "language_server_windows_x64.exe");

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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var policySvc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache);

        var reg = await policySvc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("MyApp", wsDir, "Antigravity CLI", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var ws = reg.Workspace!;
        var configuredAgent = ws.Agents[0];

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var now = DateTimeOffset.UtcNow;

        // Active proxy session whose ParentPid is detached/un-parented yet belongs to ws.Id (should enrich row, not duplicate).
        var proxies = new List<ActiveProxyRecord>
        {
            new("proxy-app", configuredAgent.Id, ws.Id, 9505, now.AddSeconds(-2), now)
        };

        // Single Antigravity CLI inside pwsh (9100) + MCP child (9103) + detached internal .gemini\antigravity helper (9104) with null CWD
        // + companion shell worker (9106) + active proxy (9505). Also an independent second terminal (9200 -> 9201) in OtherApp.
        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            new(9000, "WindowsTerminal", "WindowsTerminal.exe", null, now.AddMinutes(-5), userHome, 4),
            new(9100, "pwsh", "pwsh.exe", null, now.AddMinutes(-4), wsDir, 9000),
            new(9101, "node", "node @antigravity/cli", null, now.AddMinutes(-1), wsDir, 9100),
            new(9103, "node", "node @modelcontextprotocol/server-filesystem", null, now.AddSeconds(-30), wsDir, 9101),
            new(9104, "language_server_windows_x64", $"\"{geminiHelperExe}\" --lsp", geminiHelperExe, now.AddSeconds(-20), null, 4),
            new(9106, "node", "node antigravity-worker", null, now.AddSeconds(-15), null, 9100),
            new(9505, "AegisX.McpProxy", $"AegisX.McpProxy.exe --agent {configuredAgent.Id}", null, now.AddSeconds(-2), wsDir, null),
            new(9200, "pwsh", "pwsh.exe", null, now.AddMinutes(-3), secondWsDir, 9000),
            new(9201, "claude", "claude", null, now.AddMinutes(-1), secondWsDir, 9200)
        };

        var snapshot = discovery.ReconcileSimulatedState(
            proxies,
            store.LoadAllWorkspaces(),
            processes,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            now);

        // Two genuine project sessions -> exactly 2 rows total (never 3-5 split rows).
        Assert.Equal(2, snapshot.Agents.Count);

        var myAppRow = Assert.Single(snapshot.Agents, a => string.Equals(a.MatchedWorkspaceId, ws.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(9101, myAppRow.Pid);
        Assert.Equal("MyApp", myAppRow.ProjectName);
        Assert.Equal(wsDir, myAppRow.ProjectPath);
        Assert.Equal(wsDir, myAppRow.WorkingDirectory);
        Assert.True(myAppRow.IsGuarded);
        Assert.Equal("proxy-app", myAppRow.GuardedProxyId);
        Assert.True(myAppRow.AttachedMcpCount >= 1);
        Assert.NotNull(myAppRow.ChildPids);
        Assert.Contains(9103, myAppRow.ChildPids!);
        Assert.Contains(9104, myAppRow.ChildPids!);
        Assert.Contains(9505, myAppRow.ChildPids!);

        var otherRow = Assert.Single(snapshot.Agents, a => a.Pid == 9201);
        Assert.Equal("OtherApp", otherRow.ProjectName);
        Assert.Equal(secondWsDir, otherRow.ProjectPath);
    }

    [Fact]
    public async Task AgentDiscovery_NeutralAndDotDirAgentCwdFallsThroughToParentShellAndPopulatesProjectNameAndPath()
    {
        using var temp = new TempDirectoryScope("aegisx-shell-cwd-fallthrough");
        var firstProject = temp.CreateSubdirectory("MyApp");
        temp.CreateFile(Path.Combine("MyApp", ".git"), "");
        var secondProject = temp.CreateSubdirectory("SecondApp");
        temp.CreateFile(Path.Combine("SecondApp", ".git"), "");

        var userHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var geminiDotDir = Path.Combine(userHome, ".gemini", "antigravity");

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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var updatedEvents = new List<DetectedAgentDto>();
        discovery.AgentUpdated += dto => updatedEvents.Add(dto);

        var t0 = DateTimeOffset.UtcNow;

        // Tick 1: pwsh (5100) in firstProject launches cmd.exe shim (5101); agent claude (5102) has neutral Windows\System32 CWD.
        var tick1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(5000, "WindowsTerminal", "WindowsTerminal.exe", null, t0.AddMinutes(-5), userHome, 4),
                new(5100, "pwsh", "pwsh.exe", null, t0.AddMinutes(-4), firstProject, 5000),
                new(5101, "cmd", "cmd.exe /c claude.cmd", null, t0.AddSeconds(-5), firstProject, 5100),
                new(5102, "claude", "claude", null, t0.AddSeconds(-4), @"C:\Windows\System32", 5101)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        var agent1 = Assert.Single(tick1.Agents);
        Assert.Equal(5102, agent1.Pid);
        Assert.Equal("MyApp", agent1.ProjectName);
        Assert.Equal(firstProject, agent1.ProjectPath);
        Assert.Equal(firstProject, agent1.WorkingDirectory);
        Assert.Equal("Shell CWD", agent1.AttributionSource);

        // Tick 2: cmd.exe shim (5101) exited -> tombstone bridges lineage to pwsh (5100).
        // Agent CWD is %USERPROFILE% / dot-dir (must still never appear as ProjectName/ProjectPath) AND pwsh cd's into secondProject.
        var tick2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(5000, "WindowsTerminal", "WindowsTerminal.exe", null, t0.AddMinutes(-5), userHome, 4),
                new(5100, "pwsh", "pwsh.exe", null, t0.AddMinutes(-4), secondProject, 5000),
                new(5102, "claude", "claude", null, t0.AddSeconds(-4), geminiDotDir, 5101)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0.AddSeconds(2));

        var agent2 = Assert.Single(tick2.Agents);
        Assert.Equal(5102, agent2.Pid);
        Assert.Equal("SecondApp", agent2.ProjectName);
        Assert.Equal(secondProject, agent2.ProjectPath);
        Assert.Equal(secondProject, agent2.WorkingDirectory);
        Assert.Contains(updatedEvents, u => u.Pid == 5102 && u.ProjectName == "SecondApp" && u.ProjectPath == secondProject);
    }

    [Fact]
    public async Task CliExecutionGuardService_AskUserMode_DetectsIdeTerminalCliSuspendsEmitsAndHandlesAllowBlockAndGetMode()
    {
        using var temp = new TempDirectoryScope("aegisx-askuser-flow");
        var wsDir = temp.CreateSubdirectory("MyApp");
        temp.CreateFile(Path.Combine("MyApp", ".git"), "");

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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster);
        await guard.InitializeAsync();
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options, NullLogger<PolicyEvaluationService>.Instance, cache);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var workspacePolicy = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery);
        var telemetryQuery = new TelemetryQueryService(telemetryRepo, store, proxyRepo);
        var router = new IpcRequestRouter(
            policyEval, approvalQueue, workspacePolicy, proxyLifecycle, telemetryQuery, new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance),
            NullLogger<IpcRequestRouter>.Instance, discovery, guard);

        var t0 = DateTimeOffset.UtcNow;
        controller.SetProcess(7000, "antigravity", 4, t0.AddMinutes(-10), isProtected: false);
        controller.SetProcess(7100, "pwsh", 7000, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(7101, "gemini", 7100, t0, isProtected: false);

        // Discovery must NOT fold or suppress terminal `gemini` launched inside Antigravity's integrated pwsh shell.
        var snap1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(7000, "antigravity", "Antigravity.exe", null, t0.AddMinutes(-10), wsDir, 4),
                new(7100, "pwsh", "pwsh.exe", null, t0.AddMinutes(-5), wsDir, 7000),
                new(7101, "gemini", "gemini", null, t0, wsDir, 7100)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        var geminiCli = Assert.Single(snap1.Agents, a => a.Pid == 7101);
        Assert.Equal("Agentic CLI", geminiCli.AgentArchetype);
        Assert.Equal("Gemini CLI", geminiCli.Name);

        await guard.EvaluateDiscoveredAgentsAsync(snap1.Agents);

        Assert.Contains(7101, controller.SuspendedPids);
        var prompt1 = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload));
        Assert.Equal(7101, prompt1.Pid);
        Assert.Equal("MyApp", prompt1.ProjectName);
        Assert.Equal(wsDir, prompt1.ProjectPath);
        Assert.Equal(7100, prompt1.ShellPid);

        // Router cli-guard/get-mode returns all pending CLI prompts immediately for reconnecting/newly navigated UIs.
        await using var pipe = new NdjsonPipeStream(new MemoryStream(), leaveOpen: true);
        var getModeReply = await router.RouteAsync("c1", pipe, IpcEnvelope.Create(IpcMessageTypes.CliGuardGetMode, new EmptyPayload(), id: "req-get-mode"));
        var modeState = getModeReply.DeserializePayload<CliExecutionModeStateDto>();
        Assert.NotNull(modeState);
        Assert.Equal(CliExecutionMode.AskUser, modeState!.Mode);
        var pendingFromGetMode = Assert.Single(modeState.PendingApprovals);
        Assert.Equal(prompt1.RequestId, pendingFromGetMode.RequestId);

        // Allow PID 7101 -> resumes process tree and broadcasts resolved event.
        var allowAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(prompt1.RequestId, Allow: true));
        Assert.True(allowAck.Ok, allowAck.Message);
        Assert.Contains(7101, controller.ResumedPids);

        // Launch sibling CLI (claude 7102) in the SAME pwsh (7100) -> must NOT inherit 7101 approval; triggers new prompt, then Block terminates.
        var t1 = t0.AddSeconds(2);
        controller.SetProcess(7102, "claude", 7100, t1, isProtected: false);
        var snap2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(7000, "antigravity", "Antigravity.exe", null, t0.AddMinutes(-10), wsDir, 4),
                new(7100, "pwsh", "pwsh.exe", null, t0.AddMinutes(-5), wsDir, 7000),
                new(7101, "gemini", "gemini", null, t0, wsDir, 7100),
                new(7102, "claude", "claude", null, t1, wsDir, 7100)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t1);

        await guard.EvaluateDiscoveredAgentsAsync(snap2.Agents);

        var prompt2 = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .Last();
        Assert.Equal(7102, prompt2.Pid);
        Assert.NotEqual(prompt1.RequestId, prompt2.RequestId);

        var denyAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(prompt2.RequestId, Allow: false));
        Assert.True(denyAck.Ok, denyAck.Message);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 7102 && w.ShellPid == 7100 && w.Message.Contains("was denied by user.", StringComparison.Ordinal));
        Assert.Contains(7102, controller.TerminatedPids);
    }

    [Fact]
    public async Task AgentDiscovery_CollapsesWrapperChainAndThreeMcpServersIntoSingleCliRow_AndCliBlockNeverKillsMcpPids()
    {
        using var temp = new TempDirectoryScope("aegisx-wrapper-mcp-collapse");
        var wsDir = temp.CreateSubdirectory("WrapperApp");
        temp.CreateFile(Path.Combine("WrapperApp", ".git"), "");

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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var now = DateTimeOffset.UtcNow;

        // Wrapper chain: pwsh.exe (8500) -> cmd.exe /c (8501) -> node.exe wrapper (8502) -> claude.exe (8503)
        // Plus 3 attached MCP servers (8504 npx filesystem, 8505 uvx mcp-server-git, 8506 AegisX.McpProxy.exe)
        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            new(8500, "pwsh", "pwsh.exe", null, now.AddMinutes(-3), wsDir, 4),
            new(8501, "cmd", "cmd.exe /c claude.cmd", null, now.AddMinutes(-1), wsDir, 8500),
            new(8502, "node", "node.exe @anthropic-ai/claude-code", null, now.AddMinutes(-1), wsDir, 8501),
            new(8503, "claude", "claude.exe --mcp-config mcp.json", null, now.AddSeconds(-45), wsDir, 8502),
            new(8504, "npx", "npx @modelcontextprotocol/server-filesystem", null, now.AddSeconds(-30), wsDir, 8503),
            new(8505, "uvx", "uvx mcp-server-git", null, now.AddSeconds(-25), wsDir, 8503),
            new(8506, "AegisX.McpProxy", "AegisX.McpProxy.exe", null, now.AddSeconds(-20), wsDir, 8503)
        };

        var snap = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            store.LoadAllWorkspaces(),
            processes,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            now);

        // Must produce strictly 1 Agentic CLI row and 0 standalone MCP server rows.
        var singleRow = Assert.Single(snap.Agents);
        Assert.Equal("Agentic CLI", singleRow.AgentArchetype);
        Assert.Equal("Claude Code", singleRow.Name);
        Assert.Equal(8503, singleRow.Pid);
        Assert.Equal(3, singleRow.AttachedMcpCount);
        Assert.NotNull(singleRow.AttachedMcpServers);
        Assert.Contains("filesystem", singleRow.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("git", singleRow.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("aegisx-mcpproxy", singleRow.AttachedMcpServers!, StringComparer.OrdinalIgnoreCase);
        Assert.NotNull(singleRow.McpChildPids);
        Assert.Equal(new[] { 8504, 8505, 8506 }, singleRow.McpChildPids!);
        Assert.DoesNotContain(snap.Agents, a => a.IsMcpServer || a.AgentArchetype == "MCP Server");

        // Blocking the CLI agent in Block mode terminates the CLI (8503) and wrapper (8502) but NEVER the MCP server PIDs.
        var controller = new FakeProcessExecutionController();
        controller.SetProcess(8500, "pwsh", 4, now.AddMinutes(-3), isProtected: true);
        controller.SetProcess(8501, "cmd", 8500, now.AddMinutes(-1), isProtected: true);
        controller.SetProcess(8502, "node", 8501, now.AddMinutes(-1), isProtected: false);
        controller.SetProcess(8503, "claude", 8502, now.AddSeconds(-45), isProtected: false);
        controller.SetProcess(8504, "npx", 8503, now.AddSeconds(-30), isProtected: false);
        controller.SetProcess(8505, "uvx", 8503, now.AddSeconds(-25), isProtected: false);
        controller.SetProcess(8506, "AegisX.McpProxy", 8503, now.AddSeconds(-20), isProtected: false);

        var guard = new CliExecutionGuardService(controller, NullLogger<CliExecutionGuardService>.Instance, discoveryService: discovery);
        await guard.SetModeAsync(CliExecutionMode.Block);
        await guard.EvaluateDiscoveredAgentsAsync(snap.Agents);

        Assert.Contains(8503, controller.TerminatedPids);
        Assert.Contains(8502, controller.TerminatedPids);
        Assert.DoesNotContain(8504, controller.TerminatedPids);
        Assert.DoesNotContain(8505, controller.TerminatedPids);
        Assert.DoesNotContain(8506, controller.TerminatedPids);
    }

    [Fact]
    public async Task AgentDiscovery_And_CliGuard_SuppressUnparentedMcpServersAndDetachedProxies_NeverLabelOrTerminateThem()
    {
        using var temp = new TempDirectoryScope("aegisx-unparented-mcp-suppress");
        var wsDir = temp.CreateSubdirectory("SoloMcpWorkspace");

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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var workspacePolicy = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache, discovery);
        var telemetryQuery = new TelemetryQueryService(telemetryRepo, store, proxyRepo);
        var controller = new FakeProcessExecutionController();
        var guard = new CliExecutionGuardService(
            controller, NullLogger<CliExecutionGuardService>.Instance, connFactory, discovery, broadcaster: broadcaster);
        var router = new IpcRequestRouter(
            policyEval, approvalQueue, workspacePolicy, proxyLifecycle, telemetryQuery, broadcaster,
            NullLogger<IpcRequestRouter>.Instance, discovery, guard);

        var reg = await workspacePolicy.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("SoloMcpWorkspace", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var ws = reg.Workspace!;
        var agent = ws.Agents[0];

        var now = DateTimeOffset.UtcNow;
        var proxies = new List<ActiveProxyRecord>
        {
            new("proxy-orphan", agent.Id, ws.Id, 9604, now.AddSeconds(-5), now)
        };

        // Unparented MCP servers + detached ActiveProxyRecord with NO active AI agent running:
        var processes = new List<AgentDiscoveryService.ProcessSample>
        {
            new(9600, "pwsh", "pwsh.exe", null, now.AddMinutes(-2), wsDir, 4),
            new(9601, "uvx", "uvx mcp-server-sqlite", null, now.AddSeconds(-10), wsDir, 9600),
            new(9602, "cmd", "cmd.exe /c npx -y @modelcontextprotocol/server-filesystem", null, now.AddSeconds(-8), wsDir, 9600),
            new(9603, "python", "python -m mcp.server.stdio", null, now.AddSeconds(-6), wsDir, 4),
            new(9604, "AegisX.McpProxy", $"AegisX.McpProxy.exe --agent {agent.Id}", null, now.AddSeconds(-5), wsDir, 4)
        };

        // Direct classifier never labels any of these "Agentic CLI".
        foreach (var proc in processes.Where(p => p.Pid >= 9601))
        {
            var classified = AgentDiscoveryService.ClassifyCommandLineStrict(proc.CommandLine, proc.MainModulePath);
            Assert.NotEqual("Agentic CLI", classified.Archetype);
            Assert.True(classified.IsMcpChild);
            Assert.Equal("MCP Server", classified.Archetype);
        }

        // Reconcile state -> 0 agents emitted (all unparented MCP servers & unmatched ActiveProxyRecord suppressed).
        var snap = discovery.ReconcileSimulatedState(
            proxies,
            store.LoadAllWorkspaces(),
            processes,
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            now);
        Assert.Empty(snap.Agents);

        await using var pipe = new NdjsonPipeStream(new MemoryStream(), leaveOpen: true);
        var listReply = await router.RouteAsync("c1", pipe, IpcEnvelope.Create(IpcMessageTypes.AgentsListDetected, new EmptyPayload(), id: "req-list-mcp"));
        var listedSnapshot = listReply.DeserializePayload<DetectedAgentsSnapshotDto>();
        Assert.NotNull(listedSnapshot);
        Assert.Empty(listedSnapshot!.Agents);

        // Even in Block mode, CliExecutionGuardService must NEVER terminate uvx/MCP server processes
        // (including defense-in-depth if a stale/synthetic MCP server DTO were supplied directly).
        controller.SetProcess(9600, "pwsh", 4, now.AddMinutes(-2), isProtected: true);
        controller.SetProcess(9601, "uvx", 9600, now.AddSeconds(-10), isProtected: false);
        controller.SetProcess(9604, "AegisX.McpProxy", 4, now.AddSeconds(-5), isProtected: false);

        await guard.SetModeAsync(CliExecutionMode.Block);
        var staleMcpDto = new DetectedAgentDto(
            "detected-9601-uvx", "sqlite", "uvx", 9601, AgentRuntimeKind.Local,
            null, "MCP", [], [], wsDir, "uvx mcp-server-sqlite", false, null, ws.Id, ws.Name, agent.Id, [], now,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", ShellPid: 9600, IsMcpServer: false);

        await guard.EvaluateDiscoveredAgentsAsync(snap.Agents);
        await guard.EvaluateDiscoveredAgentsAsync([staleMcpDto]);

        Assert.DoesNotContain(9601, controller.TerminatedPids);
        Assert.DoesNotContain(9604, controller.TerminatedPids);
        Assert.Empty(controller.WrittenTerminations);
    }

    [Fact]
    public async Task GuardedWorkspace_EvaluatesAllSevenToolCallCategoriesWithoutKillingMcpServers()
    {
        using var temp = new TempDirectoryScope("aegisx-tool-governance-7tools");
        var wsDir = temp.CreateSubdirectory("GuardedToolsRepo");
        var readmePath = temp.CreateFile(Path.Combine("GuardedToolsRepo", "README.md"), "# Guarded");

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
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(
            store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance, cache);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var workspacePolicy = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache);

        var reg = await workspacePolicy.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("GuardedToolsRepo", wsDir, "Claude Code", AttachGuard: true));
        Assert.True(reg.Ok, reg.Error);
        var agentId = reg.Workspace!.Agents[0].Id;

        // Explicitly configure all 7 canonical tool permissions cleanly.
        var update = await workspacePolicy.UpdateAgentRulesAsync(new AgentUpdateRulesRequest(
            agentId,
            GuardAttached: true,
            Permissions:
            [
                new ToolPermissionDto("read_file", "Read files", PolicyRuleDecision.Allow),
                new ToolPermissionDto("list_directory", "List dir", PolicyRuleDecision.Allow),
                new ToolPermissionDto("search_file", "Search files", PolicyRuleDecision.Allow),
                new ToolPermissionDto("write_file", "Write files", PolicyRuleDecision.Ask),
                new ToolPermissionDto("delete_file", "Delete files", PolicyRuleDecision.Block),
                new ToolPermissionDto("execute_command", "Run shell", PolicyRuleDecision.Ask),
                new ToolPermissionDto("fetch_url", "Fetch URL", PolicyRuleDecision.Block)
            ],
            PathJailPatterns: [$"{wsDir}\\**"],
            ShellRegexPatterns: []));
        Assert.True(update.Ok, update.Message);

        // Allowed tools: read_file, list_directory, search_file
        Assert.Equal(TelemetryDecision.Allowed, (await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-read", agentId, "read_file", JsonSerializer.Serialize(new { path = readmePath })))).TelemetryDecision);
        Assert.Equal(TelemetryDecision.Allowed, (await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-list", agentId, "list_directory", JsonSerializer.Serialize(new { path = wsDir })))).TelemetryDecision);
        Assert.Equal(TelemetryDecision.Allowed, (await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-search", agentId, "search_file", JsonSerializer.Serialize(new { path = wsDir })))).TelemetryDecision);

        // Blocked tools: delete_file, fetch_url
        var deleteRes = await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-del", agentId, "delete_file", JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal("Block", deleteRes.Decision);
        Assert.Equal(TelemetryDecision.Blocked, deleteRes.TelemetryDecision);
        Assert.StartsWith("AegisX is blocking this folder", deleteRes.Reason, StringComparison.OrdinalIgnoreCase);

        var fetchRes = await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-fetch", agentId, "fetch_url", JsonSerializer.Serialize(new { url = "https://example.com" })));
        Assert.Equal("Block", fetchRes.Decision);
        Assert.Equal(TelemetryDecision.Blocked, fetchRes.TelemetryDecision);

        // Legacy Ask values submitted through UpdateAgentRulesAsync normalize cleanly to Block (binary Allow | Block).
        var savedAgent = store.FindAgent(agentId)!.Value.Agent;
        Assert.DoesNotContain(savedAgent.Permissions, p => p.Decision == PolicyRuleDecision.Ask);
        Assert.Equal(PolicyRuleDecision.Block, savedAgent.Permissions.First(p => p.Tool == ToolActionMapper.WriteFile).Decision);
        Assert.Equal(PolicyRuleDecision.Block, savedAgent.Permissions.First(p => p.Tool == ToolActionMapper.ExecuteCommand).Decision);

        var writeRes = await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-write", agentId, "write_file", JsonSerializer.Serialize(new { path = readmePath })));
        Assert.Equal("Block", writeRes.Decision);
        Assert.Equal(TelemetryDecision.Blocked, writeRes.TelemetryDecision);
        Assert.False(writeRes.IsFromAskPrompt);

        var execRes = await policyEval.EvaluateToolCallAsync(
            new ToolEvaluateRequest("t-exec", agentId, "execute_command", JsonSerializer.Serialize(new { command = "dotnet test" })));
        Assert.Equal("Block", execRes.Decision);
        Assert.Equal(TelemetryDecision.Blocked, execRes.TelemetryDecision);
        Assert.False(execRes.IsFromAskPrompt);
        Assert.Empty(approvalQueue.GetPendingApprovals());
    }

    [Fact]
    public async Task CliExecutionGuardService_AskUserMode_CmdAndNodeWrapperInPwsh_SuspendsEmitsAndHandlesAllowAndBlock()
    {
        using var temp = new TempDirectoryScope("aegisx-cmd-node-askuser");
        var wsDir = temp.CreateSubdirectory("WrapperNotifyRepo");
        temp.CreateFile(Path.Combine("WrapperNotifyRepo", ".git"), "");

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

        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster);

        await guard.InitializeAsync();
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var t0 = DateTimeOffset.UtcNow;
        controller.SetProcess(9800, "pwsh", 4, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(9801, "cmd", 9800, t0, isProtected: true);
        controller.SetProcess(9802, "node", 9801, t0.AddMilliseconds(25), isProtected: false);

        // 1. Launch claude.cmd -> node.exe @anthropic-ai/claude-code inside pwsh.exe while AskUser is active.
        var snap1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(9800, "pwsh", "pwsh.exe", null, t0.AddMinutes(-5), wsDir, 4),
                new(9801, "cmd", "cmd.exe /c claude.cmd", null, t0, wsDir, 9800),
                new(9802, "node", "node.exe C:\\Users\\dev\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js", @"C:\Program Files\nodejs\node.exe", t0.AddMilliseconds(25), wsDir, 9801)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        var claudeNode = Assert.Single(snap1.Agents);
        Assert.Equal(9802, claudeNode.Pid);
        Assert.Equal("Agentic CLI", claudeNode.AgentArchetype);
        Assert.Equal("Claude Code", claudeNode.Name);

        await guard.EvaluateDiscoveredAgentsAsync(snap1.Agents);

        Assert.Contains(9802, controller.SuspendedPids);
        var prompt1 = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload));
        Assert.False(string.IsNullOrWhiteSpace(prompt1.RequestId));
        Assert.Equal("Claude Code", prompt1.AgentName);
        Assert.Equal(9802, prompt1.Pid);
        Assert.Equal(9800, prompt1.ShellPid);
        Assert.Equal("WrapperNotifyRepo", prompt1.ProjectName);
        Assert.Equal(wsDir, prompt1.ProjectPath);

        // Allow resumes PID 9802.
        var allowAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(prompt1.RequestId, Allow: true));
        Assert.True(allowAck.Ok, allowAck.Message);
        Assert.Contains(9802, controller.ResumedPids);

        // 2. Launch a second CLI via cmd -> node (@openai/codex) in the SAME pwsh shell -> triggers new prompt, then Block terminates it.
        var t1 = t0.AddSeconds(2);
        controller.SetProcess(9811, "cmd", 9800, t1, isProtected: true);
        controller.SetProcess(9812, "node", 9811, t1.AddMilliseconds(25), isProtected: false);

        var snap2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(9800, "pwsh", "pwsh.exe", null, t0.AddMinutes(-5), wsDir, 4),
                new(9801, "cmd", "cmd.exe /c claude.cmd", null, t0, wsDir, 9800),
                new(9802, "node", "node.exe C:\\Users\\dev\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js", @"C:\Program Files\nodejs\node.exe", t0.AddMilliseconds(25), wsDir, 9801),
                new(9811, "cmd", "cmd.exe /c codex.cmd", null, t1, wsDir, 9800),
                new(9812, "node", "node.exe C:\\Users\\dev\\AppData\\Roaming\\npm\\node_modules\\@openai\\codex\\bin\\codex.js", @"C:\Program Files\nodejs\node.exe", t1.AddMilliseconds(25), wsDir, 9811)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t1);

        await guard.EvaluateDiscoveredAgentsAsync(snap2.Agents);

        Assert.Contains(9812, controller.SuspendedPids);
        var prompt2 = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .Last();
        Assert.False(string.IsNullOrWhiteSpace(prompt2.RequestId));
        Assert.NotEqual(prompt1.RequestId, prompt2.RequestId);
        Assert.Equal("Codex CLI", prompt2.AgentName);
        Assert.Equal(9812, prompt2.Pid);

        var denyAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(prompt2.RequestId, Allow: false));
        Assert.True(denyAck.Ok, denyAck.Message);
        Assert.Contains(9812, controller.TerminatedPids);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 9812 && w.ShellPid == 9800 && w.Message.Contains("was denied by user.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AgentDiscovery_VisualStudioEmbeddedCopilotWorker_DoesNotTriggerCopilotCliPrompt()
    {
        using var temp = new TempDirectoryScope("aegisx-vs-copilot-filter");
        var wsDir = temp.CreateSubdirectory("SampleVsApp");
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
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance, cache);
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster);
        await guard.InitializeAsync();
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var t0 = DateTimeOffset.UtcNow;
        var vsCopilotExe = @"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CopilotCli\copilot.exe";
        var vsCopilotCmd = $"\"{vsCopilotExe}\" --no-auto-update --disable-builtin-mcps --log-dir C:\\Users\\dev\\AppData\\Local\\Temp\\VSGitHubCopilotLogs\\id\\cli_logs --headless --stdio --auth-token-env COPILOT_SDK_AUTH_TOKEN --no-auto-login";

        // 1. Visual Studio's embedded headless CopilotCli worker must NOT surface as GitHub Copilot CLI or trigger AskUser.
        var snap1 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(20440, "devenv", @"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\devenv.exe", @"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\devenv.exe", t0.AddMinutes(-10), wsDir, 4),
                new(6492, "copilot", vsCopilotCmd, vsCopilotExe, t0, wsDir, 20440)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t0);

        Assert.DoesNotContain(snap1.Agents, a => string.Equals(a.Name, "GitHub Copilot CLI", StringComparison.OrdinalIgnoreCase));
        await guard.EvaluateDiscoveredAgentsAsync(snap1.Agents);
        Assert.DoesNotContain(broadcaster.Events, e => e.Type == IpcMessageTypes.CliGuardApprovalRequested);
        Assert.DoesNotContain(6492, controller.SuspendedPids);

        // 2. Real user-launched interactive `gh copilot suggest` inside Terminal MUST still trigger GitHub Copilot CLI + AskUser.
        var t1 = t0.AddSeconds(2);
        controller.SetProcess(6510, "gh", 6500, t1, isProtected: false);
        var snap2 = discovery.ReconcileSimulatedState(
            Array.Empty<ActiveProxyRecord>(),
            Array.Empty<ProjectWorkspace>(),
            [
                new(6500, "pwsh", "pwsh.exe", null, t0.AddMinutes(-5), wsDir, 4),
                new(6510, "gh", "gh.exe copilot suggest \"list files\"", @"C:\Program Files\GitHub CLI\gh.exe", t1, wsDir, 6500)
            ],
            Array.Empty<AgentDiscoveryService.TcpConnectionSample>(),
            new Dictionary<IPAddress, string>(),
            t1);

        var copilotCli = Assert.Single(snap2.Agents);
        Assert.Equal("GitHub Copilot CLI", copilotCli.Name);
        Assert.Equal("Agentic CLI", copilotCli.AgentArchetype);
        await guard.EvaluateDiscoveredAgentsAsync(snap2.Agents);
        Assert.Contains(6510, controller.SuspendedPids);
        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.CliGuardApprovalRequested &&
            e.Payload is CliApprovalPromptDto dto &&
            dto.Pid == 6510 &&
            dto.AgentName == "GitHub Copilot CLI");
    }

    [Fact]
    public async Task CliExecutionGuardService_SwitchToAskUser_FreezesAlreadyRunningCliEmitsIsAlreadyRunningAndHandlesYesAndNo()
    {
        using var temp = new TempDirectoryScope("aegisx-askuser-already-running");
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

        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var discovery = new FakeDiscoveryService();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-10), isProtected: true);
        controller.SetProcess(8201, "claude", 500, t0.AddMinutes(-2), isProtected: false);
        controller.SetProcess(8202, "gemini", 500, t0.AddMinutes(-1), isProtected: false);
        controller.SetProcess(8203, "npx", 8201, t0.AddMinutes(-1), isProtected: false);

        var runningClaude = new DetectedAgentDto(
            "detected-8201-claude", "Claude Code", "claude", 8201, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoOne", "claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        var runningGemini = new DetectedAgentDto(
            "detected-8202-gemini", "Gemini CLI", "gemini", 8202, AgentRuntimeKind.Cloud,
            "Google Gemini", null, [], [], @"C:\RepoTwo", "gemini.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        var mcpProcess = new DetectedAgentDto(
            "detected-8203-mcp", "filesystem", "npx", 8203, AgentRuntimeKind.Cloud,
            null, null, [], [], @"C:\RepoOne", "npx @modelcontextprotocol/server-filesystem", false, null, null, null, null, [], t0,
            AgentArchetype: "MCP Server", IsMcpServer: true);
        var pwshProcess = new DetectedAgentDto(
            "detected-500-pwsh", "pwsh", "pwsh", 500, AgentRuntimeKind.Cloud,
            null, null, [], [], @"C:\RepoOne", "pwsh.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI");

        discovery.SetSnapshot([runningClaude, runningGemini, mcpProcess, pwshProcess]);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster);
        await guard.InitializeAsync();

        var state = await guard.SetModeAsync(CliExecutionMode.AskUser);
        Assert.Equal(CliExecutionMode.AskUser, state.Mode);

        // Both running Agentic CLI agents are frozen with IsAlreadyRunning=true; MCP Server and pwsh are untouched.
        Assert.Contains(8201, controller.SuspendedPids);
        Assert.Contains(8202, controller.SuspendedPids);
        Assert.DoesNotContain(8203, controller.SuspendedPids);
        Assert.DoesNotContain(500, controller.SuspendedPids);

        var prompts = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .ToList();
        Assert.Equal(2, prompts.Count);
        Assert.All(prompts, p => Assert.True(p.IsAlreadyRunning));
        Assert.All(prompts, p => Assert.Equal(30, p.TimeoutSeconds));

        var claudePrompt = Assert.Single(prompts, p => p.Pid == 8201);
        var geminiPrompt = Assert.Single(prompts, p => p.Pid == 8202);

        // Clicking Yes resumes 8201 cleanly.
        var yesAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(claudePrompt.RequestId, Allow: true));
        Assert.True(yesAck.Ok);
        Assert.Contains(8201, controller.ResumedPids);

        // Clicking No stops 8202 with terminal message.
        var noAck = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(geminiPrompt.RequestId, Allow: false));
        Assert.True(noAck.Ok);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8202 && w.ShellPid == 500 && w.Message.Contains("was denied by user.", StringComparison.Ordinal));
        Assert.Contains(8202, controller.TerminatedPids);
    }

    [Fact]
    public async Task CliExecutionGuardService_UnansweredAskUserPrompt_AutoBlocksOnTimeoutAndBroadcastsTimeoutReason()
    {
        using var temp = new TempDirectoryScope("aegisx-askuser-timeout");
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

        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var discovery = new FakeDiscoveryService();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(8301, "codex", 500, t0, isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster,
            approvalTimeout: TimeSpan.FromMilliseconds(180));
        await guard.InitializeAsync();
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var launchAgent = new DetectedAgentDto(
            "detected-8301-codex", "Codex CLI", "codex", 8301, AgentRuntimeKind.Cloud,
            "OpenAI", null, [], [], @"C:\RepoTimeout", "codex.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([launchAgent]);

        var prompt = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload));

        // Wait for daemon timeout watcher to expire fail-closed.
        CliApprovalResolvedEvent? resolved = null;
        for (int i = 0; i < 40 && resolved is null; i++)
        {
            await Task.Delay(50);
            resolved = broadcaster.Events
                .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalResolved)
                .Select(e => (CliApprovalResolvedEvent)e.Payload)
                .FirstOrDefault(r => r.RequestId == prompt.RequestId);
        }

        Assert.NotNull(resolved);
        Assert.False(resolved!.Allowed);
        Assert.Equal("timeout", resolved.Reason);
        Assert.Contains(8301, controller.TerminatedPids);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8301 &&
            w.Message.Contains("was denied because the approval request timed out (no response).", StringComparison.Ordinal));
        Assert.Empty(guard.GetModeState().PendingApprovals);
    }

    [Fact]
    public async Task CliExecutionGuardService_DismissedNotification_ImmediatelyBlocksAndPrintsTerminalNotice()
    {
        using var temp = new TempDirectoryScope("aegisx-askuser-dismissed");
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

        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var discovery = new FakeDiscoveryService();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(8401, "gemini", 500, t0, isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            connFactory,
            discovery,
            broadcaster: broadcaster);
        await guard.InitializeAsync();
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var cliDto = new DetectedAgentDto(
            "detected-8401-gemini", "Gemini CLI", "gemini", 8401, AgentRuntimeKind.Cloud,
            "Google Gemini", null, [], [], @"C:\RepoDismiss", "gemini.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([cliDto]);

        var prompt = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload));

        var ack = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(prompt.RequestId, Allow: false, Reason: "dismissed"));
        Assert.True(ack.Ok);
        Assert.Contains(8401, controller.TerminatedPids);
        Assert.Contains(controller.WrittenTerminations, w =>
            w.Pid == 8401 &&
            w.ShellPid == 500 &&
            w.Message.Contains("approval notification was dismissed.", StringComparison.Ordinal));

        var resolved = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalResolved)
                .Select(e => (CliApprovalResolvedEvent)e.Payload));
        Assert.False(resolved.Allowed);
        Assert.Equal("dismissed", resolved.Reason);
    }

    [Fact]
    public async Task CliExecutionGuardService_PreLaunchGate_HoldsUntilApprovedDeniesOnBlockAndTimesOutFailClosed()
    {
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(8501, "claude", 500, t0, isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            broadcaster: broadcaster,
            approvalTimeout: TimeSpan.FromMilliseconds(200));

        // 1. Block mode denies pre-launch immediately.
        await guard.SetModeAsync(CliExecutionMode.Block);
        var blockedRes = await guard.EvaluatePreLaunchAsync(new CliPreLaunchRequest(8501, "claude.exe", "Claude Code", @"C:\RepoPre", "claude.exe", 500, "pwsh.exe"));
        Assert.False(blockedRes.Allow);
        Assert.Contains("is blocked by AegisX policy.", blockedRes.TerminalErrorMessage);

        // 2. AskUser mode holds launch synchronously until DecidePendingAsync approves it.
        await guard.SetModeAsync(CliExecutionMode.AskUser);
        var heldTask = guard.EvaluatePreLaunchAsync(new CliPreLaunchRequest(8501, "claude.exe", "Claude Code", @"C:\RepoPre", "claude.exe", 500, "pwsh.exe"));

        CliApprovalPromptDto? heldPrompt = null;
        for (int i = 0; i < 20 && heldPrompt is null; i++)
        {
            await Task.Delay(15);
            heldPrompt = broadcaster.Events
                .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload)
                .FirstOrDefault(p => p.Pid == 8501);
        }

        Assert.NotNull(heldPrompt);
        Assert.False(heldPrompt!.IsAlreadyRunning);
        Assert.False(heldTask.IsCompleted);

        var ack = await guard.DecidePendingAsync(new CliApprovalDecisionRequest(heldPrompt.RequestId, Allow: true));
        Assert.True(ack.Ok);
        var allowRes = await heldTask;
        Assert.True(allowRes.Allow);

        // 3. Another unapproved launch under AskUser times out fail-closed.
        controller.SetProcess(8502, "codex", 500, t0.AddSeconds(1), isProtected: false);
        var timedOutRes = await guard.EvaluatePreLaunchAsync(new CliPreLaunchRequest(8502, "codex.exe", "Codex CLI", @"C:\RepoPre", "codex.exe", 500, "pwsh.exe"));
        Assert.False(timedOutRes.Allow);
        Assert.True(timedOutRes.TimedOut);
        Assert.Contains("timed out (no response).", timedOutRes.TerminalErrorMessage);
    }

    [Fact]
    public async Task CliExecutionGuardService_ConsecutiveSweepsAndChildProcesses_EmitSingleNotificationAndNoSpam()
    {
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(8601, "claude", 500, t0, isProtected: false);
        controller.SetProcess(8602, "node", 8601, t0.AddMilliseconds(10), isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            broadcaster: broadcaster,
            approvalTimeout: TimeSpan.FromSeconds(5));
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var primaryDto = new DetectedAgentDto(
            "detected-8601-claude", "Claude Code", "claude", 8601, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoSpam", "claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        var siblingSameFamily = new DetectedAgentDto(
            "detected-8602-claude", "Claude Code", "claude", 8602, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoSpam", "node.exe", false, null, null, null, null, [], t0.AddMilliseconds(10),
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);

        for (int i = 0; i < 5; i++)
        {
            await guard.EvaluateDiscoveredAgentsAsync([primaryDto, siblingSameFamily]);
            await Task.Delay(35);
        }

        var prompts = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .ToList();
        Assert.Single(prompts);
        Assert.Equal(8601, prompts[0].Pid);
        Assert.Single(guard.GetModeState().PendingApprovals);
    }

    [Fact]
    public async Task CliExecutionGuardService_DecideAllowAndDismiss_CancelTimeoutsAndBroadcastUiDeltas()
    {
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(8701, "gemini", 500, t0, isProtected: false);
        controller.SetProcess(8702, "codex", 500, t0.AddSeconds(1), isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            broadcaster: broadcaster,
            approvalTimeout: TimeSpan.FromMilliseconds(220));
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var allowDto = new DetectedAgentDto(
            "detected-8701-gemini", "Gemini CLI", "gemini", 8701, AgentRuntimeKind.Cloud,
            "Google Gemini", null, [], [], @"C:\RepoDecide", "gemini.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([allowDto]);

        var allowPrompt = Assert.Single(
            broadcaster.Events.Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
                .Select(e => (CliApprovalPromptDto)e.Payload));

        var allowAck = await guard.DecideAsync(new CliApprovalDecisionRequest(allowPrompt.RequestId, Allow: true, Reason: "user_allowed", Decision: "Allow"));
        Assert.True(allowAck.Ok);

        // Wait past the 220 ms timeout to confirm timeout timer was atomically cancelled.
        await Task.Delay(320);
        Assert.DoesNotContain(8701, controller.TerminatedPids);
        Assert.Contains(8701, controller.ResumedPids);
        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.CliGuardApprovalResolved &&
            e.Payload is CliApprovalResolvedEvent rev &&
            rev.RequestId == allowPrompt.RequestId &&
            rev.Allowed &&
            rev.Decision == "Allow");
        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.VerdictRecorded &&
            e.Payload is TelemetryCallDto v &&
            v.AgentName == "Gemini CLI" &&
            v.Decision == TelemetryDecision.Allowed);
        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.AgentUpdated &&
            e.Payload is DetectedAgentDeltaEvent delta &&
            delta.Agent.Pid == 8701);

        var dismissDto = new DetectedAgentDto(
            "detected-8702-codex", "Codex CLI", "codex", 8702, AgentRuntimeKind.Cloud,
            "OpenAI", null, [], [], @"C:\RepoDecide", "codex.exe", false, null, null, null, null, [], t0.AddSeconds(1),
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([dismissDto]);

        var dismissPrompt = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .Single(p => p.Pid == 8702);

        var dismissAck = await guard.DecideAsync(new CliApprovalDecisionRequest(dismissPrompt.RequestId, Allow: false, Reason: "dismissed", Decision: "Block"));
        Assert.True(dismissAck.Ok);
        Assert.Contains(8702, controller.TerminatedPids);
        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.CliGuardApprovalResolved &&
            e.Payload is CliApprovalResolvedEvent rev &&
            rev.RequestId == dismissPrompt.RequestId &&
            !rev.Allowed &&
            rev.Decision == "Block" &&
            rev.Reason == "dismissed");
        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.AgentExited &&
            e.Payload is AgentExitedEvent exited &&
            exited.Pid == 8702);
    }

    [Fact]
    public async Task CliExecutionGuardService_BeginShutdown_CancelsTimersResumesAgentsAndSuppressesFuturePrompts()
    {
        var controller = new FakeProcessExecutionController();
        var broadcaster = new RecordingBroadcaster();
        var t0 = DateTimeOffset.UtcNow;

        controller.SetProcess(500, "pwsh", 100, t0.AddMinutes(-5), isProtected: true);
        controller.SetProcess(8801, "claude", 500, t0, isProtected: false);
        controller.SetProcess(8802, "gemini", 500, t0.AddSeconds(1), isProtected: false);

        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            broadcaster: broadcaster,
            approvalTimeout: TimeSpan.FromMilliseconds(200));
        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var activeDto = new DetectedAgentDto(
            "detected-8801-claude", "Claude Code", "claude", 8801, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoShutdown", "claude.exe", false, null, null, null, null, [], t0,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([activeDto]);
        Assert.Single(guard.GetModeState().PendingApprovals);

        guard.BeginShutdown();

        Assert.Empty(guard.GetModeState().PendingApprovals);
        Assert.Contains(8801, controller.ResumedPids);
        Assert.DoesNotContain(8801, controller.TerminatedPids);

        for (int i = 0; i < 40 && !broadcaster.Events.Any(e =>
            e.Type == IpcMessageTypes.CliGuardApprovalResolved &&
            e.Payload is CliApprovalResolvedEvent rev &&
            rev.Pid == 8801 &&
            rev.Reason == "shutdown"); i++)
        {
            await Task.Delay(15);
        }

        Assert.Contains(broadcaster.Events, e =>
            e.Type == IpcMessageTypes.CliGuardApprovalResolved &&
            e.Payload is CliApprovalResolvedEvent rev &&
            rev.Pid == 8801 &&
            rev.Reason == "shutdown");

        // Wait past original timeout and sweep another agent: nothing should block or emit prompts after shutdown.
        await Task.Delay(280);
        Assert.DoesNotContain(8801, controller.TerminatedPids);

        var postShutdownDto = new DetectedAgentDto(
            "detected-8802-gemini", "Gemini CLI", "gemini", 8802, AgentRuntimeKind.Cloud,
            "Google Gemini", null, [], [], @"C:\RepoShutdown", "gemini.exe", false, null, null, null, null, [], t0.AddSeconds(1),
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 500);
        await guard.EvaluateDiscoveredAgentsAsync([postShutdownDto]);

        Assert.Single(broadcaster.Events, e => e.Type == IpcMessageTypes.CliGuardApprovalRequested);
        Assert.Empty(guard.GetModeState().PendingApprovals);
    }

    [Fact]
    public async Task RegisterWorkspace_ValidatesFolderOnly_AutoDerivesName_AndRespectsAttachGuardAndSafePreset()
    {
        using var temp = new TempDirectoryScope("aegisx-reg-validate");
        var folderGuarded = temp.CreateSubdirectory("MyGuardedFolder");
        var folderDetached = temp.CreateSubdirectory("MyDetachedFolder");
        var filePath = temp.CreateFile("not-a-folder.txt", "hello");
        var missingDir = Path.Combine(temp.Path, "DoesNotExist");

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
        var bootstrapper = new SchemaBootstrapper(connFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync();

        var telemetryRepo = new TelemetryRepository(connFactory);
        var sessionRepo = new SessionApprovalRepository(connFactory);
        var proxyRepo = new ActiveProxyRepository(connFactory);
        using var store = new WorkspaceGuardrailStore(options);
        store.WarmUp();
        var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
        cache.ReloadFromStore();

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var svc = new WorkspacePolicyService(
            store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance, cache);

        // 1. Reject existing file path.
        var fileReject = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("", filePath, "", AttachGuard: true, ApplySafePreset: true));
        Assert.False(fileReject.Ok);
        Assert.Equal("Add a folder, not a file.", fileReject.Error);

        // 2. Reject missing directory path.
        var missingReject = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("", missingDir, "", AttachGuard: true, ApplySafePreset: true));
        Assert.False(missingReject.Ok);
        Assert.Equal("Folder doesn't exist.", missingReject.Error);

        // 3. Register with blank Name + AttachGuard=true + ApplySafePreset=true -> auto-derives folder name and applies Safe preset.
        var regGuarded = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest(
            Name: "",
            Path: $"\"{folderGuarded}{Path.DirectorySeparatorChar}\"",
            InitialAgentName: "Claude Code",
            AttachGuard: true,
            ApplySafePreset: true));
        Assert.True(regGuarded.Ok, regGuarded.Error);
        Assert.Equal("MyGuardedFolder", regGuarded.Workspace!.Name);
        Assert.True(regGuarded.Workspace.IsGuardAttached);
        Assert.All(regGuarded.Workspace.BasicRules!, r => Assert.Equal(PolicyRuleDecision.Allow, r.Decision));
        var guardedAgent = Assert.Single(regGuarded.Workspace.Agents);
        Assert.True(guardedAgent.GuardAttached);
        Assert.All(
            guardedAgent.Permissions.Where(p => ToolActionMapper.IsAgentCommandRuleTool(p.Tool)),
            p => Assert.Equal(PolicyRuleDecision.Block, p.Decision));

        // 4. Register with AttachGuard=false -> registers detached.
        var regDetached = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest(
            Name: "",
            Path: folderDetached,
            InitialAgentName: "",
            AttachGuard: false,
            ApplySafePreset: false));
        Assert.True(regDetached.Ok, regDetached.Error);
        Assert.Equal("MyDetachedFolder", regDetached.Workspace!.Name);
        Assert.False(regDetached.Workspace.IsGuardAttached);
    }

    [Fact]
    public async Task VaultIntegrity_LegacyV3Vault_WithoutWarmUp_VerifiesCleanlyAndUpgradesAtomicallyOnNextRegister()
    {
        using var temp = new TempDirectoryScope("aegisx-v3-upgrade-nowarmup");
        var legacyDir = temp.CreateSubdirectory("LegacyRepo");
        var secondDir = temp.CreateSubdirectory("SecondRepo");
        var vaultDir = temp.CreateSubdirectory("vault");

        CreateSyntheticPreRefactorV3Vault(vaultDir, "ws-legacyv3", "LegacyRepo", legacyDir, "ag-legacyv3", "Claude Code");

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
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

        // Open fresh store WITHOUT calling WarmUp(): raw v3 verify must succeed before post-verify normalization runs.
        string secondWsId;
        using (var store = new WorkspaceGuardrailStore(options))
        {
            Assert.True(store.VerifyIntegrity(out var verifyErr), verifyErr);
            Assert.False(store.IsTamperedDenyAll);

            var loadedBeforeRegister = store.LoadAllWorkspaces();
            var legacyWs = Assert.Single(loadedBeforeRegister);
            Assert.Equal("ws-legacyv3", legacyWs.Id);
            var legacyAgent = Assert.Single(legacyWs.Agents);
            Assert.True(legacyAgent.OverrideBasicRules);
            Assert.All(
                ToolActionMapper.AgentCommandTools,
                tool => Assert.Contains(legacyAgent.Permissions, p =>
                    string.Equals(p.Tool, tool, StringComparison.OrdinalIgnoreCase) &&
                    p.Decision is PolicyRuleDecision.Allow or PolicyRuleDecision.Block));

            var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
            cache.ReloadFromStore();
            var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
            var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
            var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
            var svc = new WorkspacePolicyService(
                store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
                NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo);

            var reg2 = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("SecondRepo", secondDir, ""));
            Assert.True(reg2.Ok, reg2.Error);
            secondWsId = reg2.Workspace!.Id;
            Assert.Empty(reg2.Workspace.Agents);
        }

        // Manifest must now be Version 4 with v4 digests for both legacy & newly registered workspaces (zero mixed v3/v4).
        using (var manifestDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vaultDir, "vault.manifest.aegisx"))))
        {
            Assert.Equal(4, manifestDoc.RootElement.GetProperty("Version").GetInt32());
            var digests = manifestDoc.RootElement.GetProperty("ProjectDigests");
            Assert.True(digests.TryGetProperty("ws-legacyv3", out _));
            Assert.True(digests.TryGetProperty(secondWsId, out _));
        }

        using (var freshCore = new SecureGuardrailStore(vaultDir))
        {
            Assert.True(freshCore.VerifyIntegrity(out var err), err);
            Assert.True(freshCore.TryLoadAllProjectsVerified(out var all, out var loadErr), loadErr);
            Assert.Equal(2, all.Count);
        }

        using (var freshDaemon = new WorkspaceGuardrailStore(options))
        {
            freshDaemon.WarmUp();
            Assert.True(freshDaemon.VerifyIntegrity(out var err), err);
            Assert.False(freshDaemon.IsTamperedDenyAll);
            Assert.Equal(2, freshDaemon.LoadAllWorkspaces().Count);
        }

        // Flip 1 byte in the upgraded legacy workspace file -> fail-closed tamper detection must still trigger.
        var targetFile = Path.Combine(vaultDir, "projects", "ws-legacyv3.aegisx");
        File.SetAttributes(targetFile, FileAttributes.Normal);
        var raw = File.ReadAllBytes(targetFile);
        raw[^1] ^= 0xFF;
        File.WriteAllBytes(targetFile, raw);

        using (var tamperedStore = new WorkspaceGuardrailStore(options))
        {
            Assert.False(tamperedStore.VerifyIntegrity(out var tamperErr));
            Assert.False(string.IsNullOrWhiteSpace(tamperErr));
            Assert.True(tamperedStore.IsTamperedDenyAll);
        }
    }

    [Fact]
    public async Task VaultIntegrity_LegacyV3Vault_WithWarmUp_AndEmptyAgentRegistration_PassesAndDetectsPreUpgradeTamper()
    {
        using var temp = new TempDirectoryScope("aegisx-v3-upgrade-warmup");
        var legacyDir = temp.CreateSubdirectory("LegacyRepo");
        var secondDir = temp.CreateSubdirectory("SecondEmptyAgentRepo");
        var vaultDir = temp.CreateSubdirectory("vault");

        CreateSyntheticPreRefactorV3Vault(vaultDir, "ws-legacywarm", "LegacyRepo", legacyDir, "ag-legacywarm", "Claude Code");

        var options = Options.Create(new AegisOptions
        {
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDir,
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

        using (var store = new WorkspaceGuardrailStore(options))
        {
            store.WarmUp();
            Assert.False(store.IsTamperedDenyAll);
            Assert.True(store.VerifyIntegrity(out var warmErr), warmErr);

            using (var manifestDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(vaultDir, "vault.manifest.aegisx"))))
            {
                Assert.Equal(4, manifestDoc.RootElement.GetProperty("Version").GetInt32());
            }

            var cache = new RuleSnapshotCache(store, NullLogger<RuleSnapshotCache>.Instance);
            cache.ReloadFromStore();
            var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
            var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
            var proxyLifecycle = new ProxyLifecycleService(proxyRepo, store, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
            var svc = new WorkspacePolicyService(
                store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
                NullLogger<WorkspacePolicyService>.Instance, cache, boundaryRepository: boundaryRepo);

            var reg = await svc.RegisterWorkspaceAsync(new WorkspaceRegisterRequest("SecondEmptyAgentRepo", secondDir, ""));
            Assert.True(reg.Ok, reg.Error);
        }

        // Now test pre-upgrade byte tampering on a separate un-upgraded v3 vault: must still fail closed.
        var tamperedVaultDir = temp.CreateSubdirectory("tampered-v3-vault");
        CreateSyntheticPreRefactorV3Vault(tamperedVaultDir, "ws-v3bad", "LegacyRepo", legacyDir, "ag-v3bad", "Claude Code");
        var badFile = Path.Combine(tamperedVaultDir, "projects", "ws-v3bad.aegisx");
        File.SetAttributes(badFile, FileAttributes.Normal);
        var bytes = File.ReadAllBytes(badFile);
        bytes[^1] ^= 0xAA;
        File.WriteAllBytes(badFile, bytes);

        using var badStore = new WorkspaceGuardrailStore(tamperedVaultDir);
        Assert.False(badStore.VerifyIntegrity(out var badErr));
        Assert.False(string.IsNullOrWhiteSpace(badErr));
        Assert.True(badStore.IsTamperedDenyAll);
    }

    private static void CreateSyntheticPreRefactorV3Vault(
        string vaultDir,
        string wsId,
        string wsName,
        string wsPath,
        string agentId,
        string agentName)
    {
        // Initialize keys via store first.
        using (var seed = new SecureGuardrailStore(vaultDir))
        {
            seed.WarmUp();
            var ws = new ProjectWorkspace
            {
                Id = wsId,
                Name = wsName,
                Path = wsPath,
                IsGuardAttached = true,
                BasicRules = ToolActionMapper.CreateDefaultBasicRules()
            };
            seed.SaveProject(ws);
        }

        var canonicalPath = Path.GetFullPath(wsPath.TrimEnd('\\'));
        byte[] masterKey = UnprotectVaultKey(
            File.ReadAllBytes(Path.Combine(vaultDir, "vault.key.aegisx")),
            Encoding.UTF8.GetBytes("AegisX.GuardrailStore.v1"));
        byte[] hmacKey = UnprotectVaultKey(
            File.ReadAllBytes(Path.Combine(vaultDir, "vault.hmac.key.aegisx")),
            Encoding.UTF8.GetBytes("AegisX.VaultHmac.v1"));

        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = false,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        };
        var canonicalJsonOpts = new JsonSerializerOptions
        {
            WriteIndented = false,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        };

        // Pre-refactor v3 record: omitted OverrideBasicRules (null on deserialize), Ask decisions, <7 command rules,
        // and customized basic rule (IsCustomized = true on read_file).
        var legacyProjectRecord = new
        {
            Id = wsId,
            Name = wsName,
            Path = canonicalPath,
            FutureAccessToken = (string?)null,
            IsGuardAttached = true,
            GuardEnabled = true,
            BasicRules = new[]
            {
                new { Tool = "read_file", Scope = "Read files in project", Decision = "Allow", IsCustomized = false },
                new { Tool = "list_directory", Scope = "List directories in project", Decision = "Allow", IsCustomized = false },
                new { Tool = "search_file", Scope = "Search files and text in project", Decision = "Allow", IsCustomized = false }
            },
            UpdatedUtc = DateTimeOffset.UtcNow,
            Agents = new[]
            {
                new
                {
                    Id = agentId,
                    Name = agentName,
                    ShortName = "Claude",
                    ProjectId = wsId,
                    ProjectName = wsName,
                    WorkspacePath = canonicalPath,
                    GuardAttached = true,
                    Connected = false,
                    Permissions = new[]
                    {
                        new { Tool = "read_file", Scope = "Read files in project", Decision = "Block", IsCustomized = true },
                        new { Tool = "write_file", Scope = "Write workspace files", Decision = "Ask", IsCustomized = true },
                        new { Tool = "execute_command", Scope = "Run shell commands", Decision = "Ask", IsCustomized = true }
                    },
                    PathJailPatterns = new[] { $"{canonicalPath}\\**" },
                    ShellRegexPatterns = new[] { @"^rm\s+-rf" }
                }
            }
        };

        var projFile = Path.Combine(vaultDir, "projects", $"{wsId}.aegisx");
        WriteTestVaultAegisV2File(projFile, JsonSerializer.SerializeToUtf8Bytes(legacyProjectRecord, jsonOpts), masterKey, $"project:{wsId}");

        var indexRecord = new { WorkspaceIds = new[] { wsId } };
        var idxFile = Path.Combine(vaultDir, "workspaces.index.aegisx");
        WriteTestVaultAegisV2File(idxFile, JsonSerializer.SerializeToUtf8Bytes(indexRecord, jsonOpts), masterKey, "index");

        // Pre-refactor v3 canonical digest (computed WITHOUT OverrideBasicRules property!)
        var canonicalV3Payload = new
        {
            id = wsId,
            name = wsName,
            path = canonicalPath,
            futureAccessToken = string.Empty,
            isGuardAttached = true,
            guardEnabled = true,
            basicRules = new[]
            {
                new { tool = "list_directory", scope = "List directories in project", decision = "Allow" },
                new { tool = "read_file", scope = "Read files in project", decision = "Allow" },
                new { tool = "search_file", scope = "Search files and text in project", decision = "Allow" }
            },
            agents = new[]
            {
                new
                {
                    id = agentId,
                    name = agentName,
                    shortName = "Claude",
                    guardAttached = true,
                    permissions = new[]
                    {
                        new { tool = "execute_command", scope = "Run shell commands", decision = "Ask", isCustomized = true },
                        new { tool = "read_file", scope = "Read files in project", decision = "Block", isCustomized = true },
                        new { tool = "write_file", scope = "Write workspace files", decision = "Ask", isCustomized = true }
                    },
                    pathJailPatterns = new[] { $"{canonicalPath}\\**" },
                    shellRegexPatterns = new[] { @"^rm\s+-rf" }
                }
            }
        };

        string projectDigestHex = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(canonicalV3Payload, canonicalJsonOpts))).ToUpperInvariant();
        string indexDigestHex = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new[] { wsId }, canonicalJsonOpts))).ToUpperInvariant();
        string hmacInput = $"v=3|idx={indexDigestHex}|{wsId}={projectDigestHex}";
        string hmacHex = Convert.ToHexString(HMACSHA256.HashData(hmacKey, Encoding.UTF8.GetBytes(hmacInput)));

        var v3Manifest = new
        {
            Version = 3,
            IndexDigestHex = indexDigestHex,
            ProjectDigests = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [wsId] = projectDigestHex },
            IndexSha256 = (string?)null,
            ProjectHashes = (Dictionary<string, string>?)null,
            HmacHex = hmacHex
        };

        var manifestPath = Path.Combine(vaultDir, "vault.manifest.aegisx");
        File.SetAttributes(manifestPath, FileAttributes.Normal);
        File.WriteAllBytes(manifestPath, JsonSerializer.SerializeToUtf8Bytes(v3Manifest, jsonOpts));
    }

    private static void WriteTestVaultAegisV2File(string filePath, byte[] plaintext, byte[] masterKey, string aadContext)
    {
        if (File.Exists(filePath))
        {
            File.SetAttributes(filePath, FileAttributes.Normal);
        }

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] subKey = new byte[32];
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        byte[] aad = Encoding.UTF8.GetBytes(aadContext);
        byte[] info = Encoding.UTF8.GetBytes($"aegisx:v2:{aadContext}");
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, subKey, salt, info);
        using (var aes = new AesGcm(subKey, 16))
        {
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        }

        using var ms = new MemoryStream();
        using (var writer = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write("AEGX2"u8.ToArray());
            writer.Write((byte)2);
            writer.Write(salt);
            writer.Write(nonce);
            writer.Write(tag);
            writer.Write(ciphertext.Length);
            writer.Write(ciphertext);
        }

        File.WriteAllBytes(filePath, ms.ToArray());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TEST_DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref TEST_DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref TEST_DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out TEST_DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[] UnprotectVaultKey(byte[] wrapped, byte[] entropy)
    {
        var inBlob = new TEST_DATA_BLOB { cbData = wrapped.Length, pbData = Marshal.AllocHGlobal(wrapped.Length) };
        var entBlob = new TEST_DATA_BLOB { cbData = entropy.Length, pbData = Marshal.AllocHGlobal(entropy.Length) };
        TEST_DATA_BLOB outBlob = default;
        Marshal.Copy(wrapped, 0, inBlob.pbData, wrapped.Length);
        Marshal.Copy(entropy, 0, entBlob.pbData, entropy.Length);
        try
        {
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, 0x1, out outBlob))
            {
                throw new CryptographicException($"CryptUnprotectData failed: {Marshal.GetLastWin32Error()}");
            }

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, output.Length);
            return output;
        }
        finally
        {
            Marshal.FreeHGlobal(inBlob.pbData);
            Marshal.FreeHGlobal(entBlob.pbData);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }
}
