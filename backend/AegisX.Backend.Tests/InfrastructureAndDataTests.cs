using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Infrastructure;
using AegisX.Models;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace AegisX.Backend.Tests;

public sealed class InfrastructureAndDataTests
{
    [Fact]
    public void AegisOptionsValidator_ValidateOnStart_AcceptsValidOptionsAndExpandsEnvVars()
    {
        using var temp = new TempDirectoryScope("aegisx-opts-ok");
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AegisX:ServiceVersion"] = "1.4.2",
                ["AegisX:NamedPipe:Endpoint"] = @"\\.\pipe\aegisx-valid-test",
                ["AegisX:NamedPipe:MaxConcurrentClients"] = "16",
                ["AegisX:NamedPipe:ApprovalTimeoutSeconds"] = "45",
                ["AegisX:Storage:VaultDirectory"] = Path.Combine(temp.Path, "vault"),
                ["AegisX:Storage:TelemetryDatabasePath"] = Path.Combine(temp.Path, "telemetry.db"),
                ["AegisX:Storage:JournalMode"] = "wal",
                ["AegisX:Storage:TelemetryRetentionDays"] = "30",
                ["AegisX:PolicyEngine:RegexTimeoutMs"] = "100",
                ["AegisX:ProcessSupervisor:HeartbeatIntervalSeconds"] = "5",
                ["AegisX:ProcessSupervisor:HeartbeatTimeoutSeconds"] = "15"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddAegisInfrastructure(config);
        using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<IOptions<AegisOptions>>().Value;
        Assert.Equal("1.4.2", options.ServiceVersion);
        Assert.Equal("WAL", options.Storage.JournalMode);
        Assert.Equal(Path.Combine(temp.Path, "vault"), options.Storage.VaultDirectory);
    }

    [Theory]
    [InlineData("NamedPipe:Endpoint", "")]
    [InlineData("NamedPipe:Endpoint", @"\\.\pipe\")]
    [InlineData("NamedPipe:Endpoint", @"\\.\pipe\nested\bad")]
    [InlineData("NamedPipe:MaxConcurrentClients", "0")]
    [InlineData("NamedPipe:MaxConcurrentClients", "300")]
    [InlineData("NamedPipe:ApprovalTimeoutSeconds", "0")]
    [InlineData("NamedPipe:ApprovalTimeoutSeconds", "3601")]
    [InlineData("Storage:VaultDirectory", "   ")]
    [InlineData("Storage:TelemetryDatabasePath", "   ")]
    [InlineData("Storage:JournalMode", "INVALID_MODE")]
    [InlineData("Storage:TelemetryRetentionDays", "0")]
    [InlineData("PolicyEngine:RegexTimeoutMs", "5")]
    [InlineData("PolicyEngine:RegexTimeoutMs", "9999")]
    [InlineData("ProcessSupervisor:HeartbeatIntervalSeconds", "0")]
    [InlineData("ProcessSupervisor:HeartbeatTimeoutSeconds", "2")]
    public void AegisOptionsValidator_ValidateOnStart_RejectsInvalidSettings(string relativeKey, string invalidValue)
    {
        using var temp = new TempDirectoryScope("aegisx-opts-bad");
        var settings = new Dictionary<string, string?>
        {
            ["AegisX:ServiceVersion"] = "1.4.2",
            ["AegisX:NamedPipe:Endpoint"] = @"\\.\pipe\aegisx-mcp",
            ["AegisX:NamedPipe:MaxConcurrentClients"] = "16",
            ["AegisX:NamedPipe:ApprovalTimeoutSeconds"] = "60",
            ["AegisX:Storage:VaultDirectory"] = Path.Combine(temp.Path, "vault"),
            ["AegisX:Storage:TelemetryDatabasePath"] = Path.Combine(temp.Path, "telemetry.db"),
            ["AegisX:Storage:JournalMode"] = "WAL",
            ["AegisX:Storage:TelemetryRetentionDays"] = "30",
            ["AegisX:PolicyEngine:RegexTimeoutMs"] = "100",
            ["AegisX:ProcessSupervisor:HeartbeatIntervalSeconds"] = "5",
            ["AegisX:ProcessSupervisor:HeartbeatTimeoutSeconds"] = "15"
        };

        settings[$"AegisX:{relativeKey}"] = invalidValue;

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(settings)
            .Build();

        var services = new ServiceCollection();
        services.AddAegisInfrastructure(config);
        using var provider = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<AegisOptions>>().Value);
    }

    [Fact]
    public void AegisEnvironmentConfiguration_MapsDotEnvExampleVariablesAndOverridesDefaults()
    {
        var baseConfig = new Dictionary<string, string?>
        {
            ["AegisX:NamedPipe:Endpoint"] = @"\\.\pipe\default",
            ["AegisX:Storage:VaultDirectory"] = @"C:\default\vault",
            ["AegisX:Storage:TelemetryDatabasePath"] = @"C:\default\telemetry.db",
            ["AegisX:NamedPipe:ApprovalTimeoutSeconds"] = "60",
            ["Serilog:MinimumLevel:Default"] = "Information"
        };

        var flatEnv = new Dictionary<string, string?>
        {
            [AegisEnvironmentConfiguration.EnvPipeEndpoint] = @"\\.\pipe\aegisx-env-override",
            [AegisEnvironmentConfiguration.EnvVaultDirectory] = @"C:\custom\vault",
            [AegisEnvironmentConfiguration.EnvTelemetryDbPath] = @"C:\custom\telemetry.db",
            [AegisEnvironmentConfiguration.EnvApprovalTimeoutSeconds] = "120",
            [AegisEnvironmentConfiguration.EnvLogLevel] = "Debug"
        };

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(baseConfig)
            .AddAegisEnvironmentOverrides(flatEnv)
            .Build();

        Assert.Equal(@"\\.\pipe\aegisx-env-override", config["AegisX:NamedPipe:Endpoint"]);
        Assert.Equal(@"C:\custom\vault", config["AegisX:Storage:VaultDirectory"]);
        Assert.Equal(@"C:\custom\telemetry.db", config["AegisX:Storage:TelemetryDatabasePath"]);
        Assert.Equal("120", config["AegisX:NamedPipe:ApprovalTimeoutSeconds"]);
        Assert.Equal("Debug", config["Serilog:MinimumLevel:Default"]);
    }

    [Theory]
    [InlineData(@"\\.\pipe\aegisx-mcp", "aegisx-mcp")]
    [InlineData(@"\\.\PIPE\aegisx-custom", "aegisx-custom")]
    [InlineData("aegisx-plain", "aegisx-plain")]
    public void PipeEndpointHelper_ExtractsValidPipeNames(string endpoint, string expectedName)
    {
        Assert.Equal(expectedName, PipeEndpointHelper.ExtractPipeName(endpoint));
        Assert.Equal($@"\\.\pipe\{expectedName}", PipeEndpointHelper.NormalizeEndpoint(endpoint));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"\\.\pipe\")]
    [InlineData(@"\\.\pipe\dir\name")]
    [InlineData(@"\\.\pipe\dir/name")]
    [InlineData(@"aegisx*bad")]
    public void PipeEndpointHelper_RejectsInvalidPipeNames(string invalidEndpoint)
    {
        Assert.False(PipeEndpointHelper.TryExtractPipeName(invalidEndpoint, out _, out _));
        Assert.Throws<ArgumentException>(() => PipeEndpointHelper.ExtractPipeName(invalidEndpoint));
    }

    [Fact]
    public async Task NdjsonPipeStream_RoundTripsConcurrentEnvelopesAndEnforcesMaxLineSize()
    {
        using var duplex = new AnonymousPipeDuplex();
        await using var writerPipe = new NdjsonPipeStream(duplex.ClientToServerWrite, leaveOpen: true);
        await using var readerPipe = new NdjsonPipeStream(duplex.ClientToServerRead, leaveOpen: true);

        var env1 = IpcEnvelope.Create(
            IpcMessageTypes.ToolEvaluate,
            new ToolEvaluateRequest("call-1", "agent-1", "read_file", "{\"path\":\"src/app.cs\"}"),
            id: "req-1");
        var env2 = IpcEnvelope.CreateReply(
            "req-1",
            IpcMessageTypes.ToolDecision,
            new ToolDecisionResponse("call-1", "Allow", TelemetryDecision.Allowed, false, "OK", "Rule", "Label"));

        await Task.WhenAll(
            writerPipe.WriteEnvelopeAsync(env1).AsTask(),
            writerPipe.WriteEnvelopeAsync(env2).AsTask());

        var readA = await readerPipe.ReadEnvelopeAsync();
        var readB = await readerPipe.ReadEnvelopeAsync();

        Assert.NotNull(readA);
        Assert.NotNull(readB);

        var received = new[] { readA!, readB! };
        Assert.Contains(received, e => e.Type == IpcMessageTypes.ToolEvaluate && e.Id == "req-1");
        var decisionEnv = Assert.Single(received, e => e.Type == IpcMessageTypes.ToolDecision);
        Assert.Equal("req-1", decisionEnv.Id);
        var decision = decisionEnv.DeserializePayload<ToolDecisionResponse>();
        Assert.NotNull(decision);
        Assert.Equal(TelemetryDecision.Allowed, decision!.TelemetryDecision);

        // Verify UTF-8 without BOM + bounded max line rejection
        using var boundedMem = new MemoryStream();
        await using var boundedWriter = new NdjsonPipeStream(boundedMem, leaveOpen: true, maxLineBytes: 256);
        var oversized = IpcEnvelope.Create(
            IpcMessageTypes.ToolEvaluate,
            new ToolEvaluateRequest("call-big", "agent-1", "read_file", new string('x', 500)));
        await Assert.ThrowsAsync<InvalidDataException>(() => boundedWriter.WriteEnvelopeAsync(oversized).AsTask());
    }

    [Fact]
    public async Task SchemaBootstrapper_InitializesSchemaIdempotentlyWithWalAndForeignKeys()
    {
        using var temp = new TempDirectoryScope("aegisx-schema");
        var dbPath = Path.Combine(temp.Path, "nested", "telemetry.db");
        using var factory = new SqliteConnectionFactory(dbPath, "WAL");
        var bootstrapper = new SchemaBootstrapper(
            factory,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<SchemaBootstrapper>.Instance);

        var schemaPath = TestFactories.FindRepoSchemaSqlPath();
        await bootstrapper.EnsureInitializedAsync(schemaPath);
        await bootstrapper.EnsureInitializedAsync(schemaPath); // Idempotent re-run

        await using var conn = await factory.OpenConnectionAsync();

        await using (var journalCmd = conn.CreateCommand())
        {
            journalCmd.CommandText = "PRAGMA journal_mode;";
            var mode = Convert.ToString(await journalCmd.ExecuteScalarAsync());
            Assert.Equal("wal", mode, ignoreCase: true);
        }

        await using (var fkCmd = conn.CreateCommand())
        {
            fkCmd.CommandText = "PRAGMA foreign_keys;";
            var fkEnabled = Convert.ToInt64(await fkCmd.ExecuteScalarAsync());
            Assert.Equal(1L, fkEnabled);
        }

        await using (var tablesCmd = conn.CreateCommand())
        {
            tablesCmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name;";
            var tables = new List<string>();
            await using var reader = await tablesCmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                tables.Add(reader.GetString(0));
            }

            Assert.Contains("telemetry_calls", tables);
            Assert.Contains("session_approvals", tables);
            Assert.Contains("active_proxies", tables);
        }
    }

    [Fact]
    public async Task TelemetryRepository_RoundTripsFiltersKpisAndPruning()
    {
        using var temp = new TempDirectoryScope("aegisx-tel-repo");
        var dbPath = Path.Combine(temp.Path, "telemetry.db");
        using var factory = new SqliteConnectionFactory(dbPath);
        var bootstrapper = new SchemaBootstrapper(
            factory,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        var repo = new TelemetryRepository(factory);
        var now = DateTimeOffset.UtcNow;

        await repo.InsertAsync(new TelemetryCallRecord(
            "call-allow", now.AddMinutes(-10), TelemetryDecision.Allowed, false,
            "ws-1", "ag-1", "Coder", "Alpha", "read_file", "src/100%_safe.cs", "Workspace Policy", "Allowed Path"));

        await repo.InsertAsync(new TelemetryCallRecord(
            "call-approve", now.AddMinutes(-5), TelemetryDecision.Approved, true,
            "ws-1", "ag-1", "Coder", "Alpha", "write_file", "src/new.cs", "Interactive Approval", "Approved Path"));

        await repo.InsertAsync(new TelemetryCallRecord(
            "call-block", now.AddMinutes(-1), TelemetryDecision.Blocked, false,
            "ws-1", "ag-1", "Coder", "Alpha", "delete_file", ".env", "Secret Guard", "Blocked Path"));

        await repo.InsertAsync(new TelemetryCallRecord(
            "call-old", now.AddDays(-5), TelemetryDecision.Blocked, false,
            "ws-1", "ag-1", "Coder", "Alpha", "delete_file", "old.txt", "Explicit Block", "Blocked Path"));

        var all = await repo.QueryAsync(TelemetryFilter.All, null, 50);
        Assert.Equal(4, all.Count);
        Assert.Equal("call-block", all[0].Id); // Ordered DESC

        var approvedOnly = await repo.QueryAsync(TelemetryFilter.Approved, null, 50);
        var approved = Assert.Single(approvedOnly);
        Assert.Equal("call-approve", approved.Id);
        Assert.True(approved.IsFromAskPrompt);

        var wildcardSearch = await repo.QueryAsync(TelemetryFilter.All, "100%_safe", 50);
        var matched = Assert.Single(wildcardSearch);
        Assert.Equal("call-allow", matched.Id);

        var (allowed24h, blocked24h) = await repo.GetKpis24hAsync(now);
        Assert.Equal(2, allowed24h); // Allowed + Approved inside 24h
        Assert.Equal(1, blocked24h); // Only call-block inside 24h (call-old excluded)

        int pruned = await repo.PruneOlderThanAsync(now.AddDays(-1));
        Assert.Equal(1, pruned);
        Assert.Equal(3, (await repo.QueryAsync(TelemetryFilter.All, null, 50)).Count);
    }

    [Fact]
    public async Task SessionApprovalRepository_RoundTripsGrantExpiryRevokeAndPurge()
    {
        using var temp = new TempDirectoryScope("aegisx-sess-repo");
        using var factory = new SqliteConnectionFactory(Path.Combine(temp.Path, "telemetry.db"));
        var bootstrapper = new SchemaBootstrapper(
            factory,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        var repo = new SessionApprovalRepository(factory);
        var now = DateTimeOffset.UtcNow;

        await repo.GrantAsync("agent-a", "write_file", now, now.AddMinutes(10));
        await repo.GrantAsync("agent-a", "execute_command", now.AddHours(-2), now.AddMinutes(-1));
        await repo.GrantAsync("agent-b", "write_file", now, null);

        Assert.True(await repo.IsApprovedAsync("agent-a", "write_file", now));
        Assert.False(await repo.IsApprovedAsync("agent-a", "execute_command", now));

        // Upsert updates existing expiry
        await repo.GrantAsync("agent-a", "write_file", now, now.AddHours(1));
        var activeForA = await repo.GetApprovedToolsAsync("agent-a", now);
        Assert.Single(activeForA, "write_file");

        int purged = await repo.PurgeExpiredAsync(now);
        Assert.Equal(1, purged);

        int revoked = await repo.RevokeForAgentAsync("agent-a");
        Assert.Equal(1, revoked);
        Assert.False(await repo.IsApprovedAsync("agent-a", "write_file", now));
        Assert.True(await repo.IsApprovedAsync("agent-b", "write_file", now));
    }

    [Fact]
    public async Task ActiveProxyRepository_RoundTripsUpsertHeartbeatDeleteAndPrune()
    {
        using var temp = new TempDirectoryScope("aegisx-proxy-repo");
        using var factory = new SqliteConnectionFactory(Path.Combine(temp.Path, "telemetry.db"));
        var bootstrapper = new SchemaBootstrapper(
            factory,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        var repo = new ActiveProxyRepository(factory);
        var now = DateTimeOffset.UtcNow;

        await repo.UpsertAsync(new ActiveProxyRecord("proxy-1", "ag-1", "ws-1", 1001, now.AddMinutes(-5), now.AddMinutes(-5)));
        await repo.UpsertAsync(new ActiveProxyRecord("proxy-2", "ag-2", "ws-1", 1002, now.AddMinutes(-1), now.AddMinutes(-1)));

        Assert.True(await repo.UpdateHeartbeatAsync("proxy-2", now));
        Assert.False(await repo.UpdateHeartbeatAsync("missing-proxy", now));

        int pruned = await repo.PruneStaleAsync(now.AddMinutes(-2));
        Assert.Equal(1, pruned);

        var remaining = await repo.ListAsync();
        var active = Assert.Single(remaining);
        Assert.Equal("proxy-2", active.Id);

        Assert.True(await repo.DeleteAsync("proxy-2"));
        Assert.Empty(await repo.ListAsync());
    }

    [Fact]
    public void WorkspaceGuardrailStore_EncryptsAndRoundTripsWorkspacesInIsolatedVault()
    {
        using var temp = new TempDirectoryScope("aegisx-vault");
        var vaultDir = temp.CreateSubdirectory("vault");
        var wsDir = temp.CreateSubdirectory("workspace");

        using var store = new WorkspaceGuardrailStore(vaultDir);
        store.WarmUp();

        var workspace = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-vault-1", agentId: "ag-vault-1");
        store.SaveWorkspace(workspace);

        var encryptedFiles = Directory.GetFiles(vaultDir, "*.aegisx", SearchOption.AllDirectories);
        Assert.NotEmpty(encryptedFiles);
        var rawBytes = File.ReadAllText(encryptedFiles[0], Encoding.UTF8);
        Assert.DoesNotContain("ws-vault-1", rawBytes, StringComparison.Ordinal);

        var loaded = store.GetWorkspace("ws-vault-1");
        Assert.NotNull(loaded);
        Assert.Equal("TestProject", loaded!.Name);

        var foundExact = store.FindAgent("ag-vault-1");
        var foundCaseInsensitive = store.FindAgent("AG-VAULT-1");
        Assert.NotNull(foundExact);
        Assert.NotNull(foundCaseInsensitive);
        Assert.Equal("ag-vault-1", foundCaseInsensitive!.Value.Agent.Id);

        store.DeleteWorkspace("ws-vault-1");
        Assert.Null(store.GetWorkspace("ws-vault-1"));
    }

    [Fact]
    public void PipeSecurityFactory_BuildCurrentUserPipeSecurity_OmitsBroadGroups()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var security = PipeSecurityFactory.BuildCurrentUserPipeSecurity();
        var sddl = security.GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);

        // Should never grant access to Everyone (WD), Builtin Users (BU), or Authenticated Users (AU).
        Assert.DoesNotContain(";WD)", sddl, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(";BU)", sddl, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(";AU)", sddl, StringComparison.OrdinalIgnoreCase);
        // Should explicitly deny Network access (NU).
        Assert.Contains("D;;", sddl, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(";NU)", sddl, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SchemaBootstrapper_EmbeddedResource_InitializesWithoutDiskFile()
    {
        using var temp = new TempDirectoryScope("aegisx-embedded-schema");
        using var factory = new SqliteConnectionFactory(Path.Combine(temp.Path, "telemetry.db"), "WAL");
        var bootstrapper = new SchemaBootstrapper(
            factory,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<SchemaBootstrapper>.Instance);

        await bootstrapper.EnsureInitializedAsync();

        await using var conn = await factory.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('telemetry_calls', 'session_approvals', 'active_proxies');";
        Assert.Equal(3L, Convert.ToInt64(await cmd.ExecuteScalarAsync()));
    }

    [Fact]
    public void PipeEndpointHelper_ScopesPipeAndMutexNamesByUserSid()
    {
        var pipeA = PipeEndpointHelper.BuildUserSidScopedEndpoint(@"\\.\pipe\aegisx-mcp", "S-1-5-21-1000-1001");
        var pipeB = PipeEndpointHelper.BuildUserSidScopedEndpoint(@"\\.\pipe\aegisx-mcp", "S-1-5-21-1000-1002");
        var mutexA = PipeEndpointHelper.BuildUserSidScopedMutexName("AegisX.Daemon", "S-1-5-21-1000-1001");
        var mutexB = PipeEndpointHelper.BuildUserSidScopedMutexName("AegisX.Daemon", "S-1-5-21-1000-1002");

        Assert.StartsWith(@"\\.\pipe\aegisx-mcp-", pipeA, StringComparison.Ordinal);
        Assert.NotEqual(pipeA, pipeB);
        Assert.StartsWith(@"Local\AegisX.Daemon.", mutexA, StringComparison.Ordinal);
        Assert.NotEqual(mutexA, mutexB);
    }

    [Fact]
    public void WorkspaceGuardrailStore_And_RuleSnapshotCache_TriggerDenyAllWhenHmacTampered()
    {
        using var temp = new TempDirectoryScope("aegisx-tamper");
        var vaultDir = temp.CreateSubdirectory("vault");
        var wsDir = temp.CreateSubdirectory("workspace");

        using (var store = new WorkspaceGuardrailStore(vaultDir))
        {
            store.WarmUp();
            var workspace = TestFactories.CreateWorkspace(wsDir, workspaceId: "ws-tamper", agentId: "ag-tamper");
            store.SaveWorkspace(workspace);

            var cache = new AegisX.Daemon.Services.RuleSnapshotCache(
                store,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<AegisX.Daemon.Services.RuleSnapshotCache>.Instance);
            var cleanSnapshot = cache.ReloadFromStore();
            Assert.False(cleanSnapshot.IsTamperedDenyAll);
            Assert.True(cleanSnapshot.AgentsById.ContainsKey("ag-tamper"));
        }

        // Externally corrupt encrypted project bytes to trigger HMAC/GCM tamper detection.
        var projectFile = Directory.GetFiles(Path.Combine(vaultDir, "projects"), "*.aegisx").Single();
        var bytes = File.ReadAllBytes(projectFile);
        bytes[^1] ^= 0xFF;
        File.SetAttributes(projectFile, FileAttributes.Normal);
        File.WriteAllBytes(projectFile, bytes);

        using (var reopenedStore = new WorkspaceGuardrailStore(vaultDir))
        {
            reopenedStore.WarmUp();
            Assert.True(reopenedStore.IsTamperedDenyAll);

            var cache = new AegisX.Daemon.Services.RuleSnapshotCache(
                reopenedStore,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<AegisX.Daemon.Services.RuleSnapshotCache>.Instance);
            var tamperedSnapshot = cache.ReloadFromStore();
            Assert.True(tamperedSnapshot.IsTamperedDenyAll);
            Assert.Empty(tamperedSnapshot.AgentsById);
        }
    }

    [Fact]
    public async Task TelemetryAuditChannel_MicroBatchesRecordsToSqliteWalAsync()
    {
        using var temp = new TempDirectoryScope("aegisx-channel");
        using var factory = new SqliteConnectionFactory(Path.Combine(temp.Path, "telemetry.db"), "WAL");
        var bootstrapper = new SchemaBootstrapper(
            factory,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync();

        var repo = new TelemetryRepository(factory);
        var opts = Options.Create(new AegisOptions());
        var channel = new TelemetryAuditChannel(
            repo,
            opts,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<TelemetryAuditChannel>.Instance);
        var worker = new AegisX.Daemon.Workers.TelemetryAuditWriterWorker(
            channel,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AegisX.Daemon.Workers.TelemetryAuditWriterWorker>.Instance);

        await worker.StartAsync(CancellationToken.None);
        try
        {
            var now = DateTimeOffset.UtcNow;
            for (int i = 0; i < 15; i++)
            {
                Assert.True(channel.TryEnqueue(new TelemetryCallRecord(
                    $"call-batch-{i}",
                    now.AddMilliseconds(i),
                    TelemetryDecision.Allowed,
                    false,
                    "ws-1",
                    "ag-1",
                    "Coder",
                    "Alpha",
                    "read_file",
                    $"file-{i}.cs",
                    "Rule",
                    "Path")));
            }

            await channel.FlushAsync();
            var rows = await repo.QueryAsync(TelemetryFilter.All, null, 50);
            Assert.Equal(15, rows.Count);
        }
        finally
        {
            await worker.StopAsync(CancellationToken.None);
            worker.Dispose();
        }
    }
}
