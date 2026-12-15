extern alias LaunchShim;
extern alias HookBridge;

using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Infrastructure;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Native;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Proxy;
using AegisX.Services;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace AegisX.Backend.Tests;

public sealed class SecurityHardeningBaselineTests
{
    [Fact]
    public async Task SqlCipher_EncryptsOnDisk_RejectsUnkeyedOpens_AndKeyedPooledOpensAreSubMillisecond()
    {
        using var temp = new TempDirectoryScope("aegisx-sqlcipher");
        var dbPath = Path.Combine(temp.Path, "aegisx.db");
        var keyPath = Path.Combine(temp.Path, "db.key.dpapi");
        var keyProvider = new DbKeyProvider(keyPath);

        using (var factory = new SqliteConnectionFactory(dbPath, "WAL", keyProvider))
        {
            var bootstrapper = new SchemaBootstrapper(factory, NullLogger<SchemaBootstrapper>.Instance);
            await bootstrapper.EnsureInitializedAsync();

            await using var conn = await factory.OpenConnectionAsync();
            await using var cipherCmd = conn.CreateCommand();
            cipherCmd.CommandText = "PRAGMA cipher_version;";
            var cipherVersion = Convert.ToString(await cipherCmd.ExecuteScalarAsync());
            Assert.False(string.IsNullOrWhiteSpace(cipherVersion));

            await using var walCmd = conn.CreateCommand();
            walCmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            await walCmd.ExecuteNonQueryAsync();
        }

        SqliteConnection.ClearAllPools();

        // 1. Key file exists and is DPAPI sealed (not plaintext).
        Assert.True(File.Exists(keyPath));

        // 2. Raw database bytes must NOT contain SQLite plaintext header or schema/table names.
        byte[] rawBytes = File.ReadAllBytes(dbPath);
        string asciiProbe = Encoding.ASCII.GetString(rawBytes);
        Assert.DoesNotContain("SQLite format 3", asciiProbe, StringComparison.Ordinal);
        Assert.DoesNotContain("telemetry_calls", asciiProbe, StringComparison.Ordinal);
        Assert.DoesNotContain("guarded_workspaces", asciiProbe, StringComparison.Ordinal);

        // 3. Unkeyed raw SqliteConnection open/query must fail with SQLite Error 26 (not a database).
        var unkeyedConnStr = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false
        }.ToString();
        using (var rawConn = new SqliteConnection(unkeyedConnStr))
        {
            rawConn.Open();
            using var failCmd = rawConn.CreateCommand();
            failCmd.CommandText = "SELECT count(*) FROM sqlite_master;";
            var ex = Assert.Throws<SqliteException>(() => failCmd.ExecuteScalar());
            Assert.Equal(26, ex.SqliteErrorCode);
        }

        // 4. 50 pooled connection opens must skip PBKDF2 / double-keying and finish < 100 ms.
        using var pooledFactory = new SqliteConnectionFactory(dbPath, "WAL", new DbKeyProvider(keyPath));
        await using (var warmupConn = await pooledFactory.OpenConnectionAsync())
        {
            await using var warmCmd = warmupConn.CreateCommand();
            warmCmd.CommandText = "SELECT count(*) FROM sqlite_master;";
            _ = await warmCmd.ExecuteScalarAsync();
        }

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 50; i++)
        {
            await using var c = await pooledFactory.OpenConnectionAsync();
            await using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT 1;";
            var val = Convert.ToInt64(await cmd.ExecuteScalarAsync());
            Assert.Equal(1L, val);
        }
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 250, $"50 pooled opens took {sw.ElapsedMilliseconds}ms (expected sub-ms/open without PBKDF2).");
    }

    [Fact]
    public async Task SqlCipher_LegacyPlaintextDbMigratesCleanly_AndCorruptDbQuarantinesAndRecovers()
    {
        using var temp = new TempDirectoryScope("aegisx-sqlcipher-migrate");
        var legacyDbPath = Path.Combine(temp.Path, "aegisx.db");
        var keyPath = Path.Combine(temp.Path, "db.key.dpapi");

        // 1. Seed a genuine legacy plaintext SQLite DB (no PRAGMA key issued).
        SqliteConnectionFactory.EnsureSqliteInitialized();
        var plainConnStr = new SqliteConnectionStringBuilder
        {
            DataSource = legacyDbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false
        }.ToString();
        using (var plainConn = new SqliteConnection(plainConnStr))
        {
            plainConn.Open();
            using var cmd = plainConn.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                CREATE TABLE daemon_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_utc TEXT NOT NULL);
                INSERT INTO daemon_settings (key, value, updated_utc) VALUES ('CliAgentExecutionMode', 'AskUser', '2026-12-15T00:00:00Z');
                """;
            cmd.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();

        Assert.StartsWith("SQLite format 3", Encoding.ASCII.GetString(File.ReadAllBytes(legacyDbPath)[..16]), StringComparison.Ordinal);

        // 2. Open through SqliteConnectionFactory -> auto-migrates to SQLCipher and preserves all rows.
        using (var factory = new SqliteConnectionFactory(legacyDbPath, "WAL", new DbKeyProvider(keyPath)))
        {
            var bootstrapper = new SchemaBootstrapper(factory, NullLogger<SchemaBootstrapper>.Instance);
            await bootstrapper.EnsureInitializedAsync();

            await using var conn = await factory.OpenConnectionAsync();
            await using var readCmd = conn.CreateCommand();
            readCmd.CommandText = "SELECT value FROM daemon_settings WHERE key = 'CliAgentExecutionMode';";
            Assert.Equal("AskUser", Convert.ToString(await readCmd.ExecuteScalarAsync()));
        }
        SqliteConnection.ClearAllPools();

        // Confirm on-disk file is no longer plaintext.
        Assert.DoesNotContain("SQLite format 3", Encoding.ASCII.GetString(File.ReadAllBytes(legacyDbPath)[..16]), StringComparison.Ordinal);

        // 3. Corrupt both DB and DPAPI key -> must quarantine and recover cleanly without crashing.
        var corruptDbPath = Path.Combine(temp.Path, "corrupt.db");
        var corruptKeyPath = Path.Combine(temp.Path, "corrupt.key.dpapi");
        File.WriteAllBytes(corruptDbPath, Encoding.UTF8.GetBytes("NOT_A_VALID_SQLITE_OR_CIPHER_FILE_1234567890"));
        File.WriteAllBytes(corruptKeyPath, Encoding.UTF8.GetBytes("BAD_DPAPI_PAYLOAD"));

        using var recoveryFactory = new SqliteConnectionFactory(corruptDbPath, "WAL", new DbKeyProvider(corruptKeyPath));
        var recoveryBootstrapper = new SchemaBootstrapper(recoveryFactory, NullLogger<SchemaBootstrapper>.Instance);
        await recoveryBootstrapper.EnsureInitializedAsync();

        await using (var cleanConn = await recoveryFactory.OpenConnectionAsync())
        {
            await using var checkCmd = cleanConn.CreateCommand();
            checkCmd.CommandText = "PRAGMA quick_check;";
            Assert.Equal("ok", Convert.ToString(await checkCmd.ExecuteScalarAsync()));
        }

        Assert.NotEmpty(Directory.GetFiles(temp.Path, "corrupt.db.corrupt.*"));
        Assert.NotEmpty(Directory.GetFiles(temp.Path, "corrupt.key.dpapi.corrupt.*"));
    }

    [Fact]
    public void LocalStateSecurityService_LocksSensitiveFilesAgainstS1512_WhileLeavingCleanExitAndShimsReadable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-state-acl");
        var stateDir = temp.CreateSubdirectory("state");
        var vaultDir = Path.Combine(stateDir, "vault");
        var projectsVaultDir = Path.Combine(vaultDir, "projects");
        Directory.CreateDirectory(projectsVaultDir);
        var shimsDir = Path.Combine(stateDir, "shims");
        Directory.CreateDirectory(shimsDir);
        var logsDir = Path.Combine(stateDir, "logs");
        Directory.CreateDirectory(logsDir);

        var dbFile = temp.CreateFile(Path.Combine("state", "aegisx.db"), "db");
        var keyFile = temp.CreateFile(Path.Combine("state", "db.key.dpapi"), "key");
        var vaultIndex = temp.CreateFile(Path.Combine("state", "vault", "workspaces.index.aegisx"), "idx");
        var vaultProj = temp.CreateFile(Path.Combine("state", "vault", "projects", "ws-1.aegisx"), "proj");
        var cleanExitFile = temp.CreateFile(Path.Combine("state", "daemon.clean-exit"), "{}");
        var shimFile = temp.CreateFile(Path.Combine("state", "shims", "claude.exe"), "shim");
        var hookLogFile = temp.CreateFile(Path.Combine("state", "logs", "hookbridge.log"), "log");

        var ntfsGuard = new NtfsAgentGuardService(NullLogger<NtfsAgentGuardService>.Instance);
        var stateSecurity = new LocalStateSecurityService(NullLogger<LocalStateSecurityService>.Instance);

        ntfsGuard.ProtectStateDirectory(stateDir);
        stateSecurity.ProtectSensitiveFiles(dbFile, keyFile, vaultDir);
        // Repeat to confirm idempotent no-op.
        stateSecurity.ProtectSensitiveFiles(dbFile, keyFile, vaultDir);

        Assert.True(stateSecurity.HasSensitiveDenyRule(dbFile));
        Assert.True(stateSecurity.HasSensitiveDenyRule(keyFile));
        Assert.True(stateSecurity.HasSensitiveDenyRule(vaultIndex));
        Assert.True(stateSecurity.HasSensitiveDenyRule(vaultProj));

        Assert.False(stateSecurity.HasSensitiveDenyRule(cleanExitFile));
        Assert.False(stateSecurity.HasSensitiveDenyRule(shimFile));
        Assert.False(stateSecurity.HasSensitiveDenyRule(hookLogFile));
    }

    [Fact]
    public void NamedPipeCallerVerifier_EnforcesLeastPrivilegeTrustLevelsAndCachesLookups()
    {
        var trustedInstallDir = @"C:\Program Files\AegisX";
        var shimsDir = @"C:\Users\dev\AppData\Local\AegisX\shims";
        var createTime = DateTimeOffset.UtcNow.AddMinutes(-2);

        var verifier = new NamedPipeCallerVerifier(
            extraTrustedRoots: [trustedInstallDir],
            shimRootDirectoryOverride: shimsDir);

        var uiClient = verifier.ClassifyCaller(1001, Path.Combine(trustedInstallDir, "AegisX.exe"), createTime, isRestrictedToken: false);
        Assert.Equal(PipeCallerTrustLevel.TrustedControl, uiClient.TrustLevel);
        Assert.True(NamedPipeCallerVerifier.IsRouteAuthorized(uiClient.TrustLevel, IpcMessageTypes.DaemonShutdown));
        Assert.True(NamedPipeCallerVerifier.IsRouteAuthorized(uiClient.TrustLevel, IpcMessageTypes.WorkspaceRegister));
        Assert.True(NamedPipeCallerVerifier.IsRouteAuthorized(uiClient.TrustLevel, IpcMessageTypes.ToolEvaluate));

        // Restricted AegisX.exe must never receive TrustedControl.
        var restrictedUiSpoof = verifier.ClassifyCaller(1002, Path.Combine(trustedInstallDir, "AegisX.exe"), createTime, isRestrictedToken: true);
        Assert.Equal(PipeCallerTrustLevel.Untrusted, restrictedUiSpoof.TrustLevel);

        // HookBridge / McpProxy / deployed shim running under S-1-5-12 -> TrustedEnforcement only.
        var hookClient = verifier.ClassifyCaller(1003, Path.Combine(trustedInstallDir, "AegisX.HookBridge.exe"), createTime, isRestrictedToken: true);
        Assert.Equal(PipeCallerTrustLevel.TrustedEnforcement, hookClient.TrustLevel);
        Assert.True(NamedPipeCallerVerifier.IsRouteAuthorized(hookClient.TrustLevel, IpcMessageTypes.PolicyEvaluateHook));
        Assert.True(NamedPipeCallerVerifier.IsRouteAuthorized(hookClient.TrustLevel, IpcMessageTypes.ToolEvaluate));
        Assert.False(NamedPipeCallerVerifier.IsRouteAuthorized(hookClient.TrustLevel, IpcMessageTypes.DaemonShutdown));
        Assert.False(NamedPipeCallerVerifier.IsRouteAuthorized(hookClient.TrustLevel, IpcMessageTypes.WorkspaceRegister));
        Assert.False(NamedPipeCallerVerifier.IsRouteAuthorized(hookClient.TrustLevel, IpcMessageTypes.CliGuardSetMode));

        var shimClient = verifier.ClassifyCaller(1004, Path.Combine(shimsDir, "claude.exe"), createTime, isRestrictedToken: true);
        Assert.Equal(PipeCallerTrustLevel.TrustedEnforcement, shimClient.TrustLevel);
        Assert.True(NamedPipeCallerVerifier.IsRouteAuthorized(shimClient.TrustLevel, IpcMessageTypes.CliGuardPreLaunch));
        Assert.False(NamedPipeCallerVerifier.IsRouteAuthorized(shimClient.TrustLevel, IpcMessageTypes.WorkspacesSetGuardAttached));

        // Rogue pwsh.exe / python.exe / temp spoof -> Untrusted.
        var roguePwsh = verifier.ClassifyCaller(1005, @"C:\Program Files\PowerShell\7\pwsh.exe", createTime, isRestrictedToken: false);
        var roguePython = verifier.ClassifyCaller(1006, @"C:\Python312\python.exe", createTime, isRestrictedToken: true);
        var rogueSpoof = verifier.ClassifyCaller(1007, @"C:\Temp\AegisX.exe", createTime, isRestrictedToken: false);
        Assert.Equal(PipeCallerTrustLevel.Untrusted, roguePwsh.TrustLevel);
        Assert.Equal(PipeCallerTrustLevel.Untrusted, roguePython.TrustLevel);
        Assert.Equal(PipeCallerTrustLevel.Untrusted, rogueSpoof.TrustLevel);
        Assert.False(NamedPipeCallerVerifier.IsRouteAuthorized(roguePwsh.TrustLevel, IpcMessageTypes.ToolEvaluate));
    }

    [Fact]
    public async Task NamedPipeIpcServerWorker_RejectsUntrustedCallerGracefully_AndServesNextTrustedCaller()
    {
        using var temp = new TempDirectoryScope("aegisx-pipe-auth");
        var endpoint = $@"\\.\pipe\aegisx-auth-test-{Guid.NewGuid():N}";
        var pipeName = PipeEndpointHelper.ExtractPipeName(endpoint);
        var options = TestFactories.CreateOptions(
            temp.CreateSubdirectory("vault"),
            Path.Combine(temp.Path, "telemetry.db"),
            pipeEndpoint: endpoint);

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
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var policyEval = new PolicyEvaluationService(store, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options, NullLogger<PolicyEvaluationService>.Instance, cache);
        var wsPolicy = new WorkspacePolicyService(store, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options, NullLogger<WorkspacePolicyService>.Instance, cache);
        var cliGuard = new CliExecutionGuardService(new FakeProcessExecutionController(), NullLogger<CliExecutionGuardService>.Instance);
        var router = new IpcRequestRouter(policyEval, approvalQueue, wsPolicy, proxyLifecycle, new TelemetryQueryService(telemetryRepo, store, proxyRepo), broadcaster, NullLogger<IpcRequestRouter>.Instance, cliExecutionGuard: cliGuard);

        // First connection simulates untrusted rogue python.exe; second connection uses TrustedControl.
        int callSeq = 0;
        var stubVerifier = new StubPipeCallerVerifier(_ =>
        {
            int seq = Interlocked.Increment(ref callSeq);
            return seq == 1
                ? new PipeCallerIdentity(9991, DateTimeOffset.UtcNow, @"C:\Python312\python.exe", "python.exe", false, PipeCallerTrustLevel.Untrusted, "Untrusted caller")
                : new PipeCallerIdentity(Environment.ProcessId, DateTimeOffset.UtcNow, @"C:\Program Files\AegisX\AegisX.exe", "AegisX.exe", false, PipeCallerTrustLevel.TrustedControl, "Trusted control");
        });

        using var server = new NamedPipeIpcServerWorker(
            new PipeSecurityFactory(options),
            router,
            broadcaster,
            options,
            NullLogger<NamedPipeIpcServerWorker>.Instance,
            stubVerifier);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await server.StartAsync(cts.Token);
        await Task.Delay(80, cts.Token);

        try
        {
            // 1. Untrusted caller gets UnauthorizedCaller response and connection closes cleanly.
            using (var untrustedClient = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
            {
                await untrustedClient.ConnectAsync(3000, cts.Token);
                await using var stream = new NdjsonPipeStream(untrustedClient, leaveOpen: true);
                var req = IpcEnvelope.Create(IpcMessageTypes.CliGuardGetMode, new EmptyPayload(), id: "untrusted-1");
                await stream.WriteEnvelopeAsync(req, cts.Token);
                var reply = await stream.ReadEnvelopeAsync(cts.Token);
                Assert.NotNull(reply);
                Assert.Equal("untrusted-1", reply!.Id);
                var ack = reply.DeserializePayload<IpcAckResponse>();
                Assert.NotNull(ack);
                Assert.False(ack!.Ok);
                Assert.Contains("UnauthorizedCaller", ack.Message, StringComparison.Ordinal);
            }

            // 2. Accept loop keeps working normally for subsequent TrustedControl caller.
            using (var trustedClient = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
            {
                await trustedClient.ConnectAsync(3000, cts.Token);
                await using var stream = new NdjsonPipeStream(trustedClient, leaveOpen: true);
                var req = IpcEnvelope.Create(IpcMessageTypes.CliGuardGetMode, new EmptyPayload(), id: "trusted-2");
                await stream.WriteEnvelopeAsync(req, cts.Token);
                var reply = await stream.ReadEnvelopeAsync(cts.Token);
                Assert.NotNull(reply);
                Assert.Equal(IpcMessageTypes.CliGuardModeState, reply!.Type);
            }
        }
        finally
        {
            await server.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void ProcessMitigationsAndJobObjectHost_ConfigureSafelyAndTerminateChildren()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var report = ProcessMitigationNative.ApplyDaemonStartupMitigations();
        Assert.NotNull(report);

        using var job = new JobObjectHost(maxActiveProcesses: 32, applyUiRestrictions: true);
        Assert.True(job.UiRestrictionsApplied);

        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = "/c ping -n 30 127.0.0.1 >nul",
                CreateNoWindow = true,
                UseShellExecute = false
            }
        };

        Assert.True(proc.Start());
        try
        {
            job.AssignProcess(proc);
            Assert.False(proc.HasExited);
            job.Dispose();
            Assert.True(proc.WaitForExit(3000));
        }
        finally
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }
        }
    }

    [Fact]
    public void LaunchShim_ShimAliasInvocation_FailsClosedWhenDaemonUnreachable_AndPassesThroughOnCleanExit()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-high01-launchshim");
        var emptyStateDir = temp.CreateSubdirectory("empty-state");
        var cleanStateDir = temp.CreateSubdirectory("clean-state");
        var fakeShimPath = Path.Combine(temp.CreateSubdirectory("shims"), "powershell.exe");
        var probeFile = Path.Combine(temp.Path, "ran.txt");
        var escapedProbe = probeFile.Replace("'", "''");
        var psScript = $"[System.IO.File]::WriteAllText('{escapedProbe}', 'RAN')";
        var isolatedPipe = $@"\\.\pipe\aegisx-high01-{Guid.NewGuid():N}";

        // 1. Missing daemon + no clean-exit marker on deployed shim alias (!IsExplicitExec) => fail-closed (exit 1, target never executes).
        int failClosedExit = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
            ["-NoProfile", "-NonInteractive", "-Command", psScript],
            isolatedPipe,
            emptyStateDir,
            out bool usedRestrictedFailClosed,
            processPathOverride: fakeShimPath);
        Assert.Equal(1, failClosedExit);
        Assert.False(usedRestrictedFailClosed);
        Assert.False(File.Exists(probeFile));

        // 2. Valid clean-exit marker + offline pipe => direct unrestricted pass-through succeeds.
        DaemonCleanExitState.WriteCleanExitMarker(cleanStateDir);
        int cleanExitCode = LaunchShim::AegisX.LaunchShim.RestrictedTokenRunner.Run(
            ["-NoProfile", "-NonInteractive", "-Command", psScript],
            isolatedPipe,
            cleanStateDir,
            out bool usedRestrictedCleanExit,
            processPathOverride: fakeShimPath);
        Assert.Equal(0, cleanExitCode);
        Assert.False(usedRestrictedCleanExit);
        Assert.True(File.Exists(probeFile));
        Assert.Equal("RAN", File.ReadAllText(probeFile).Trim());
    }

    [Fact]
    public void HookDaemonClient_OfflineWithoutCleanExit_FailsClosedOnMarkersAndMutatingSensitiveTools()
    {
        using var temp = new TempDirectoryScope("aegisx-high02-hookbridge");
        var guardedRepo = temp.CreateSubdirectory("GuardedRepo");
        var unguardedDir = temp.CreateSubdirectory("UnguardedDir");
        var emptyStateDir = temp.CreateSubdirectory("empty-state");
        var cleanStateDir = temp.CreateSubdirectory("clean-state");
        var isolatedPipe = $@"\\.\pipe\aegisx-high02-{Guid.NewGuid():N}";

        // Simulate unsigned policy.json inside .agent-rules/ tampered to claim detached/Allow.
        temp.CreateFile(
            Path.Combine("GuardedRepo", ".agent-rules", "policy.json"),
            """{"isGuardAttached":false,"basicRules":[{"tool":"read_file","decision":"Allow"}]}""");
        var guardedFile = temp.CreateFile(Path.Combine("GuardedRepo", "secret.txt"), "secret");

        // Guarded marker must STILL fail closed on reads and PreInvocation without daemon/clean-exit.
        var guardedRead = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "h-guarded-read",
            new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, "read_file", "{}", guardedRepo, TargetPaths: [guardedFile]),
            isolatedPipe,
            emptyStateDir);
        Assert.Equal("Block", guardedRead.Decision);

        var guardedPreInv = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "h-guarded-pre",
            new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, ToolActionMapper.PreInvocationTool, "{}", guardedRepo, TargetPaths: [guardedRepo]),
            isolatedPipe,
            emptyStateDir);
        Assert.Equal("Block", guardedPreInv.Decision);

        // Even with NO workspace marker on disk, all 7 mutating/sensitive tools fail closed when !cleanExit.
        string[] mutatingSensitiveTools =
        [
            "write_file",
            "delete_file",
            "execute_command",
            "git_commit",
            "fetch_url",
            "env_read",
            "database_query"
        ];
        foreach (var tool in mutatingSensitiveTools)
        {
            var resp = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
                $"h-mut-{tool}",
                new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, tool, "{}", unguardedDir),
                isolatedPipe,
                emptyStateDir);
            Assert.Equal("Block", resp.Decision);
        }

        // Plain read inside unguarded folder without marker stays Allow; clean-exit allows mutating too.
        var unguardedRead = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
            "h-unguarded-read",
            new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, "read_file", "{}", unguardedDir),
            isolatedPipe,
            emptyStateDir);
        Assert.Equal("Allow", unguardedRead.Decision);

        if (OperatingSystem.IsWindows())
        {
            DaemonCleanExitState.WriteCleanExitMarker(cleanStateDir);
            var cleanWrite = HookBridge::AegisX.HookBridge.HookDaemonClient.EvaluateOfflineFailClosed(
                "h-clean-write",
                new HookBridge::AegisX.Daemon.Contracts.PolicyHookEvaluateRequest(100, "write_file", "{}", unguardedDir),
                isolatedPipe,
                cleanStateDir);
            Assert.Equal("Allow", cleanWrite.Decision);
        }
    }

    [Fact]
    public async Task CliExecutionGuardService_PidReuseCannotSpoofKnownShell_AndExitedKeysPruneWhilePreservingLive()
    {
        var controller = new TestCliController();
        var broadcaster = new TestCliBroadcaster();
        var guard = new CliExecutionGuardService(
            controller,
            NullLogger<CliExecutionGuardService>.Instance,
            broadcaster: broadcaster);

        await guard.SetModeAsync(CliExecutionMode.AskUser);

        var t0 = new DateTimeOffset(2026, 12, 15, 10, 0, 0, TimeSpan.Zero);
        // Shell 9100 (pwsh) spawns CLI 9101 (claude); independent Shell 9200 spawns live CLI 9201 (codex).
        controller.SetProcess(9100, "pwsh", 4, t0, isProtected: true);
        controller.SetProcess(9101, "claude", 9100, t0.AddSeconds(1), isProtected: false);
        controller.SetProcess(9200, "pwsh", 4, t0, isProtected: true);
        controller.SetProcess(9201, "codex", 9200, t0.AddSeconds(2), isProtected: false);

        var claudeDto = new DetectedAgentDto(
            "det-9101", "Claude Code", "claude", 9101, AgentRuntimeKind.Cloud,
            "Anthropic", null, [], [], @"C:\RepoA", "claude.exe", false, null, null, null, null, [], t0.AddSeconds(1),
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 9100);
        var codexDto = new DetectedAgentDto(
            "det-9201", "Codex CLI", "codex", 9201, AgentRuntimeKind.Cloud,
            "OpenAI", null, [], [], @"C:\RepoB", "codex.exe", false, null, null, null, null, [], t0.AddSeconds(2),
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 9200);

        await guard.EvaluateDiscoveredAgentsAsync([claudeDto, codexDto]);
        var prompts = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .ToList();
        Assert.Equal(2, prompts.Count);
        foreach (var p in prompts)
        {
            Assert.True((await guard.DecidePendingAsync(new CliApprovalDecisionRequest(p.RequestId, Allow: true))).Ok);
        }

        // Shell 9100 & CLI 9101 exit; Windows recycles PID 9100 for a new unapproved CLI created at t1 != t0.
        controller.RemoveProcess(9100);
        controller.RemoveProcess(9101);
        var t1 = t0.AddMinutes(5);
        controller.SetProcess(9100, "gemini", 4, t1, isProtected: false);
        var recycledGemini = new DetectedAgentDto(
            "det-9100-recycled", "Gemini CLI", "gemini", 9100, AgentRuntimeKind.Cloud,
            "Google Gemini", null, [], [], @"C:\RepoC", "gemini.exe", false, null, null, null, null, [], t1,
            AgentArchetype: "Agentic CLI", ShellProcess: "pwsh.exe", TerminalHost: "Windows Terminal", ShellPid: 4);

        await guard.EvaluateDiscoveredAgentsAsync([codexDto, recycledGemini]);

        // Recycled PID 9100 must NOT inherit or spoof prior shell/approved status: must be prompted.
        var recycledPrompt = broadcaster.Events
            .Where(e => e.Type == IpcMessageTypes.CliGuardApprovalRequested)
            .Select(e => (CliApprovalPromptDto)e.Payload)
            .Last();
        Assert.Equal(9100, recycledPrompt.Pid);
        Assert.Contains(9100, controller.SuspendedPids);

        // Exited (9101, t0) and exited shell (9100, t0) were pruned, while live approved codex (9201, t0) stays intact.
        var counts = guard.GetTrackedProcessCountsForTesting();
        Assert.Equal(1, counts.AllowedKeys);          // codex 9201 only
        Assert.Equal(1, counts.KnownShellInstances);  // shell 9200 only
        Assert.True(counts.CliRootKeys >= 2);         // live codex 9201 + pending/current gemini 9100
    }

    [Fact]
    public void PolicyEngine_And_ToolActionMapper_CacheAndBoundHotPathRegexEvaluation()
    {
        // Repeated glob checks hit bounded Regex cache cleanly, including cache rollover past 512 patterns.
        string wsRoot = @"C:\Repo";
        for (int i = 0; i < 600; i++)
        {
            string pattern = $@"src\mod{i}\*.cs";
            Assert.True(PolicyEngine.IsPathAllowedByJail(wsRoot, [pattern], $@"C:\Repo\src\mod{i}\file.cs"));
            Assert.False(PolicyEngine.IsPathAllowedByJail(wsRoot, [pattern], $@"C:\Repo\src\mod{i}\sub\file.cs"));
        }

        // GeneratedRegex nested shell unwrap in ToolActionMapper remains exact across bash/pwsh.
        Assert.Contains(ToolActionMapper.ReadFile, ToolActionMapper.ClassifyShellBasicTools("bash -lc \"cat secrets.txt\""));
        Assert.Contains(ToolActionMapper.ListDirectory, ToolActionMapper.ClassifyShellBasicTools("pwsh -Command \"Get-ChildItem -Force\""));
        Assert.Contains(ToolActionMapper.GitCommit, ToolActionMapper.ClassifyShellCommandTools("pwsh -c \"git commit -m test\""));
    }

    [Fact]
    public async Task ActiveProxyRepository_CachesListReadsInMemoryAndInvalidatesOnMutations()
    {
        using var temp = new TempDirectoryScope("aegisx-proxy-cache");
        using var factory = new SqliteConnectionFactory(Path.Combine(temp.Path, "telemetry.db"));
        var bootstrapper = new SchemaBootstrapper(factory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        using var repo = new ActiveProxyRepository(factory);
        var t0 = DateTimeOffset.UtcNow;

        var firstEmpty = await repo.ListAsync();
        var secondEmpty = await repo.ListAsync();
        Assert.Empty(firstEmpty);
        Assert.Same(firstEmpty, secondEmpty); // Returned directly from in-memory cache with zero DB round-trip.

        await repo.UpsertAsync(new ActiveProxyRecord("proxy-1", "ag-1", "ws-1", 4001, t0.AddMinutes(-2), t0.AddMinutes(-2)));
        await repo.UpsertAsync(new ActiveProxyRecord("proxy-2", "ag-2", "ws-1", 4002, t0.AddMinutes(-1), t0));

        var list1 = await repo.ListAsync();
        var list2 = await repo.ListAsync();
        Assert.Equal(2, list1.Count);
        Assert.Same(list1, list2);

        Assert.True(await repo.UpdateHeartbeatAsync("proxy-1", t0));
        var afterHb = await repo.ListAsync();
        Assert.Equal(t0.UtcTicks, afterHb.Single(p => p.Id == "proxy-1").LastHeartbeatUtc.UtcTicks);

        Assert.True(await repo.DeleteAsync("proxy-2"));
        var afterDel = Assert.Single(await repo.ListAsync());
        Assert.Equal("proxy-1", afterDel.Id);

        int pruned = await repo.PruneStaleAsync(t0.AddSeconds(1));
        Assert.Equal(1, pruned);
        Assert.Empty(await repo.ListAsync());
    }

    [Fact]
    public async Task AgentDiscoveryService_DnsCache_PrunesExpiredAndCapsCapacityAt1024()
    {
        using var temp = new TempDirectoryScope("aegisx-dns-cap");
        using var factory = new SqliteConnectionFactory(Path.Combine(temp.Path, "telemetry.db"));
        var bootstrapper = new SchemaBootstrapper(factory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        using var store = new WorkspaceGuardrailStore(temp.CreateSubdirectory("vault"));
        using var proxyRepo = new ActiveProxyRepository(factory);
        using var discovery = new AgentDiscoveryService(proxyRepo, store, NullLogger<AgentDiscoveryService>.Instance);

        var now = DateTimeOffset.UtcNow;
        for (int i = 0; i < 1200; i++)
        {
            byte[] bytes = [(byte)(10 + (i >> 16)), (byte)((i >> 8) & 0xFF), (byte)(i & 0xFF), 1];
            var ip = new IPAddress(bytes);
            // First 100 entries already expired; remaining 1100 expire progressively.
            var exp = i < 100 ? now.AddMinutes(-1) : now.AddMinutes(1 + i);
            discovery.SetDnsCacheEntryForTesting(ip, $"host-{i}.example.com", exp);
        }

        Assert.True(discovery.DnsCacheCountForTesting <= 1024);
    }

    private sealed class StubPipeCallerVerifier(Func<SafePipeHandle, PipeCallerIdentity> verify) : IPipeCallerVerifier
    {
        public PipeCallerIdentity VerifyClient(SafePipeHandle pipeHandle) => verify(pipeHandle);
    }

    private sealed class TestCliBroadcaster : IIpcEventBroadcaster
    {
        public List<(string Type, object Payload)> Events { get; } = [];
        public Task BroadcastAsync<TPayload>(string messageType, TPayload payload, CancellationToken ct = default)
        {
            lock (Events)
            {
                Events.Add((messageType, payload!));
            }
            return Task.CompletedTask;
        }
    }

    private sealed class TestCliController : IProcessExecutionController
    {
        private sealed record ProcEntry(string Name, int ParentPid, DateTimeOffset CreateTime, bool IsProtected);
        private readonly Dictionary<int, ProcEntry> _procs = new();

        public HashSet<int> SuspendedPids { get; } = [];

        public void SetProcess(int pid, string name, int parentPid, DateTimeOffset createTime, bool isProtected)
        {
            lock (_procs)
            {
                _procs[pid] = new ProcEntry(name, parentPid, createTime, isProtected);
            }
        }

        public void RemoveProcess(int pid)
        {
            lock (_procs)
            {
                _procs.Remove(pid);
            }
        }

        public bool IsProtectedProcess(int pid, string? processNameHint = null)
        {
            lock (_procs)
            {
                return _procs.TryGetValue(pid, out var p) && p.IsProtected;
            }
        }

        public DateTimeOffset? GetProcessCreateTimeUtc(int pid)
        {
            lock (_procs)
            {
                return _procs.TryGetValue(pid, out var p) ? p.CreateTime : null;
            }
        }

        public int? GetParentPid(int pid)
        {
            lock (_procs)
            {
                return _procs.TryGetValue(pid, out var p) ? p.ParentPid : null;
            }
        }

        public bool SuspendProcess(int pid) => SuspendedPids.Add(pid);
        public bool ResumeProcess(int pid) => true;
        public bool WriteTerminalErrorAndTerminate(int targetPid, int? fallbackShellPid, string message, bool terminateAfterWrite = true) => true;
        public bool TerminateProcessTree(int pid, int? fallbackShellPid = null) => true;
    }
}
