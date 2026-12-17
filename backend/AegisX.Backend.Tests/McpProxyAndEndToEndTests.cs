extern alias McpProxy;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Infrastructure;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Proxy;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

using ProxyCliParser = McpProxy::AegisX.McpProxy.Cli.CliArgumentParser;
using ProxyOptions = McpProxy::AegisX.McpProxy.Configuration.McpProxyOptions;
using ProxyInterceptor = McpProxy::AegisX.McpProxy.Interception.McpStdioInterceptor;
using ProxyDaemonClient = McpProxy::AegisX.McpProxy.Ipc.DaemonPipeClient;
using ProxyIDaemonIpcClient = McpProxy::AegisX.McpProxy.Ipc.IDaemonIpcClient;
using ProxyDaemonUnavailableException = McpProxy::AegisX.McpProxy.Ipc.DaemonUnavailableException;
using ProxyDownstreamHost = McpProxy::AegisX.McpProxy.Hosting.DownstreamProcessHost;
using ProxyIDownstreamTransport = McpProxy::AegisX.McpProxy.Hosting.IDownstreamTransport;
using ProxyLineWriter = McpProxy::AegisX.McpProxy.Transport.SynchronizedLineWriter;
using ProxyToolDecisionResponse = McpProxy::AegisX.Daemon.Contracts.ToolDecisionResponse;

namespace AegisX.Backend.Tests;

public sealed class McpProxyAndEndToEndTests
{
    [Fact]
    public void CliArgumentParser_ParsesMcpClientExampleShape()
    {
        var examplePath = TestFactories.FindMcpClientExamplePath();
        using var doc = JsonDocument.Parse(File.ReadAllText(examplePath));
        var argsElement = doc.RootElement
            .GetProperty("mcpServers")
            .GetProperty("aegisx-guarded-filesystem")
            .GetProperty("args");

        var args = argsElement.EnumerateArray().Select(e => e.GetString()!).ToArray();
        var result = ProxyCliParser.Parse(args);

        Assert.True(result.Success, result.ErrorMessage);
        Assert.NotNull(result.Options);
        Assert.Equal("coder-agent", result.Options!.AgentId);
        Assert.Equal(@"\\.\pipe\aegisx-mcp", result.Options.PipeEndpoint);
        Assert.Equal("npx", result.Options.TargetCommand);
        Assert.Equal(
            ["-y", "@modelcontextprotocol/server-filesystem", @"C:\Projects\MyWorkspace"],
            result.Options.TargetArgs);
    }

    [Theory]
    [InlineData(new object[] { new[] { "--target", "npx" } })]
    [InlineData(new object[] { new[] { "--agent", "coder-agent" } })]
    [InlineData(new object[] { new[] { "--agent", "coder-agent", "--target", "npx", "--unknown-flag" } })]
    [InlineData(new object[] { new[] { "--agent", "--target", "npx" } })]
    [InlineData(new object[] { new[] { "--agent", "coder-agent", "--pipe", @"\\.\pipe\bad\name", "--target", "npx" } })]
    public void CliArgumentParser_RejectsInvalidArguments(string[] invalidArgs)
    {
        var result = ProxyCliParser.Parse(invalidArgs);
        Assert.False(result.Success);
        Assert.False(result.ShowHelp);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }

    [Fact]
    public void McpProxyOptions_LoadsJsonAndValidatesBounds()
    {
        var json = """
            {
              "AegisXProxy": {
                "PipeEndpoint": "\\\\.\\pipe\\custom-aegis",
                "ConnectTimeoutMs": 1500,
                "HeartbeatIntervalMs": 2000,
                "FailClosedOnDaemonDisconnect": false,
                "UseWindowsJobObjects": true
              }
            }
            """;

        var loaded = ProxyOptions.LoadFromJson(json);
        Assert.Equal(@"\\.\pipe\custom-aegis", loaded.PipeEndpoint);
        Assert.Equal(1500, loaded.ConnectTimeoutMs);
        Assert.Equal(2000, loaded.HeartbeatIntervalMs);
        Assert.False(loaded.FailClosedOnDaemonDisconnect);
        Assert.True(loaded.UseWindowsJobObjects);
        Assert.True(loaded.TryValidate(out _));

        loaded.ConnectTimeoutMs = 50;
        Assert.False(loaded.TryValidate(out _));

        loaded.ConnectTimeoutMs = 1000;
        loaded.HeartbeatIntervalMs = 100;
        Assert.False(loaded.TryValidate(out _));
    }

    [Fact]
    public async Task McpStdioInterceptor_PreservesFramingAndEnforcesAllowBlockAskAndOfflineFailClosed()
    {
        var stdinContent = string.Join("\n",
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""",
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/a.cs"}}}""",
            """{"jsonrpc":"2.0","id":"blk-1","method":"tools/call","params":{"name":"delete_file","arguments":{"path":"src/a.cs"}}}""",
            """{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///C:/secret/.env"}}""",
            """{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"src/b.cs"}}}""",
            """{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"offline_tool","arguments":{}}}""") + "\n";

        using var inputReader = new StringReader(stdinContent);
        using var stdoutMem = new StringWriter();
        using var stderrMem = new StringWriter();
        using var stdoutWriter = new ProxyLineWriter(stdoutMem);
        using var stderrWriter = new ProxyLineWriter(stderrMem);

        var downstream = new FakeDownstreamTransport();
        var daemonClient = new FakeDaemonClient(async (callId, tool, argsJson, _, ct) =>
        {
            if (tool == "read_file" && argsJson.Contains("secret/.env", StringComparison.OrdinalIgnoreCase))
            {
                return new ProxyToolDecisionResponse(callId, "Block", TelemetryDecision.Blocked, false, "Secret protected", "Secret Guard", "Blocked");
            }

            if (tool == "read_file")
            {
                return new ProxyToolDecisionResponse(callId, "Allow", TelemetryDecision.Allowed, false, "Within workspace", "Policy", "Allowed");
            }

            if (tool == "delete_file")
            {
                return new ProxyToolDecisionResponse(callId, "Block", TelemetryDecision.Blocked, false, "Explicit block", "Explicit Block", "Blocked");
            }

            if (tool == "write_file")
            {
                await Task.Delay(50, ct); // Simulate awaiting interactive Ask decision
                return new ProxyToolDecisionResponse(callId, "Allow", TelemetryDecision.Approved, true, "Developer approved once", "Interactive Approval", "Approved");
            }

            throw new ProxyDaemonUnavailableException("Simulated daemon offline");
        });

        var interceptor = new ProxyInterceptor(
            inputReader,
            stdoutWriter,
            stderrWriter,
            daemonClient,
            downstream,
            failClosedOnDaemonDisconnect: true);

        await interceptor.RunAsync();

        // Forwarded lines: initialize, notification, tools/list, read_file (id=3), write_file (id=6)
        Assert.Equal(5, downstream.ForwardedLines.Count);
        Assert.Contains(downstream.ForwardedLines, l => l.Contains("\"id\":1") && l.Contains("initialize"));
        Assert.Contains(downstream.ForwardedLines, l => l.Contains("notifications/initialized"));
        Assert.Contains(downstream.ForwardedLines, l => l.Contains("\"id\":2") && l.Contains("tools/list"));
        Assert.Contains(downstream.ForwardedLines, l => l.Contains("\"id\":3") && l.Contains("read_file"));
        Assert.Contains(downstream.ForwardedLines, l => l.Contains("\"id\":6") && l.Contains("write_file"));
        Assert.DoesNotContain(downstream.ForwardedLines, l => l.Contains("delete_file") || l.Contains("secret/.env") || l.Contains("offline_tool"));

        // Stdout error lines: id="blk-1", id=5 (resources/read file://), id=7 (fail-closed offline)
        var outLines = stdoutMem.ToString()
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(3, outLines.Length);

        foreach (var line in outLines)
        {
            using var errDoc = JsonDocument.Parse(line);
            var root = errDoc.RootElement;
            Assert.Equal("2.0", root.GetProperty("jsonrpc").GetString());
            Assert.Equal(-32001, root.GetProperty("error").GetProperty("code").GetInt32());
        }

        Assert.Contains(outLines, l => l.Contains("\"id\":\"blk-1\""));
        Assert.Contains(outLines, l => l.Contains("\"id\":5"));
        Assert.Contains(outLines, l => l.Contains("\"id\":7") && l.Contains("Daemon unavailable"));
    }

    [Fact]
    public void JobObjectHost_SmokeTest_TerminatesAssignedChildProcessOnDispose()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "ping.exe",
            Arguments = "-n 30 127.0.0.1",
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        }) ?? throw new InvalidOperationException("Failed to start ping.exe child process.");

        try
        {
            Assert.False(proc.HasExited);

            using (var job = new JobObjectHost())
            {
                job.AssignProcess(proc);
                Assert.False(proc.HasExited);
            }

            // Disposing JobObjectHost closes the job handle with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
            bool exited = proc.WaitForExit(3000);
            Assert.True(exited, "Assigned child process did not terminate when JobObjectHost was disposed.");
        }
        finally
        {
            if (!proc.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
            }
        }
    }

    [Fact]
    public async Task EndToEnd_NamedPipe_Daemon_Proxy_Subprocess_AllowBlockAndInteractiveAskRoundTrip()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-e2e");
        var vaultDir = temp.CreateSubdirectory("vault");
        var wsDir = temp.CreateSubdirectory("workspace");
        temp.CreateFile("workspace/src/hello.txt", "hello world");
        var dbPath = Path.Combine(temp.Path, "telemetry.db");
        var pipeEndpoint = $@"\\.\pipe\aegisx-e2e-{Guid.NewGuid():N}";
        var pipeName = PipeEndpointHelper.ExtractPipeName(pipeEndpoint);

        var options = TestFactories.CreateOptions(
            vaultDir,
            dbPath,
            pipeEndpoint: pipeEndpoint,
            approvalTimeoutSeconds: 30,
            failClosedOnTimeout: true);

        using var connectionFactory = new SqliteConnectionFactory(options);
        var bootstrapper = new SchemaBootstrapper(connectionFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        var telemetryRepo = new TelemetryRepository(connectionFactory);
        var sessionRepo = new SessionApprovalRepository(connectionFactory);
        var proxyRepo = new ActiveProxyRepository(connectionFactory);
        using var guardrailStore = new WorkspaceGuardrailStore(options);
        guardrailStore.WarmUp();

        var workspace = TestFactories.CreateWorkspace(
            wsDir,
            workspaceId: "ws-e2e",
            agentId: "agent-e2e",
            readDecision: PolicyRuleDecision.Allow,
            writeDecision: PolicyRuleDecision.Ask,
            deleteDecision: PolicyRuleDecision.Block);
        guardrailStore.SaveWorkspace(workspace);

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var policyService = new PolicyEvaluationService(
            guardrailStore, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(
            proxyRepo, guardrailStore, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var workspacePolicy = new WorkspacePolicyService(
            guardrailStore, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance);
        var telemetryQuery = new TelemetryQueryService(telemetryRepo, guardrailStore, proxyRepo);
        var router = new IpcRequestRouter(
            policyService, approvalQueue, workspacePolicy, proxyLifecycle, telemetryQuery, broadcaster,
            NullLogger<IpcRequestRouter>.Instance);

        var pipeServer = new NamedPipeIpcServerWorker(
            new PipeSecurityFactory(options),
            router,
            broadcaster,
            options,
            NullLogger<NamedPipeIpcServerWorker>.Instance);

        using var serverCts = new CancellationTokenSource();
        await pipeServer.StartAsync(serverCts.Token);

        // Connect simulated WinUI 3 Console subscriber over Named Pipe
        using var consolePipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await consolePipe.ConnectAsync(10000, serverCts.Token);
        await using var consoleNdjson = new NdjsonPipeStream(consolePipe, leaveOpen: true);

        await consoleNdjson.WriteEnvelopeAsync(
            IpcEnvelope.Create(IpcMessageTypes.ConsoleSubscribe, new ConsoleSubscribeRequest("1.4.2"), id: "sub-1"),
            serverCts.Token);

        var snapshotEnv = await consoleNdjson.ReadEnvelopeAsync(serverCts.Token);
        Assert.NotNull(snapshotEnv);
        Assert.Equal(IpcMessageTypes.StateSnapshot, snapshotEnv!.Type);
        Assert.Equal("sub-1", snapshotEnv.Id);

        // Continuously drain console push events into an unbounded channel (simulating WinUI 3 pipe reader loop).
        var consoleEvents = System.Threading.Channels.Channel.CreateUnbounded<IpcEnvelope>();
        var consoleReaderTask = Task.Run(async () =>
        {
            try
            {
                while (!serverCts.IsCancellationRequested)
                {
                    var env = await consoleNdjson.ReadEnvelopeAsync(serverCts.Token).ConfigureAwait(false);
                    if (env is null)
                    {
                        break;
                    }
                    consoleEvents.Writer.TryWrite(env);
                }
            }
            catch
            {
            }
            finally
            {
                consoleEvents.Writer.TryComplete();
            }
        });

        // Wire real McpProxy components + real PowerShell subprocess MCP echo responder
        using var stdioDuplex = new AnonymousPipeDuplex();
        using var clientStdinWriter = new StreamWriter(stdioDuplex.ClientToServerWrite, new UTF8Encoding(false), leaveOpen: false)
        {
            AutoFlush = true,
            NewLine = "\n"
        };
        using var interceptorInput = new StreamReader(stdioDuplex.ClientToServerRead, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        using var clientStdoutReader = new StreamReader(stdioDuplex.ServerToClientRead, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        using var interceptorStdoutStream = new StreamWriter(stdioDuplex.ServerToClientWrite, new UTF8Encoding(false), leaveOpen: true)
        {
            AutoFlush = true,
            NewLine = "\n"
        };
        using var interceptorStderrMem = new StringWriter();
        using var stdoutWriter = new ProxyLineWriter(interceptorStdoutStream);
        using var stderrWriter = new ProxyLineWriter(interceptorStderrMem);

        var proxyOptions = new ProxyOptions
        {
            PipeEndpoint = pipeEndpoint,
            ConnectTimeoutMs = 10000,
            HeartbeatIntervalMs = 5000,
            FailClosedOnDaemonDisconnect = true,
            UseWindowsJobObjects = true
        };

        await using var daemonClient = new ProxyDaemonClient("agent-e2e", wsDir, proxyOptions, stderrWriter, "powershell-mcp-echo");
        bool registered = await daemonClient.ConnectAndRegisterAsync(serverCts.Token);
        if (!registered)
        {
            var dbProxies = await proxyRepo.ListAsync();
            Assert.Fail($"ConnectAndRegisterAsync failed. DbProxies={dbProxies.Count}, Subscribers={broadcaster.SubscriberCount}, Stderr={interceptorStderrMem}");
        }
        Assert.False(string.IsNullOrWhiteSpace(daemonClient.ProxyId));

        // Tiny real subprocess MCP JSON-RPC responder (echoes id + method)
        const string responderScript =
            "[Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false);" +
            "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);" +
            "while(($line=[Console]::In.ReadLine()) -ne $null){" +
            "if([string]::IsNullOrWhiteSpace($line)){continue};" +
            "$req=$line|ConvertFrom-Json;" +
            "$resp=@{jsonrpc='2.0';id=$req.id;result=@{handled=$true;method=$req.method}}|ConvertTo-Json -Compress;" +
            "[Console]::Out.WriteLine($resp);[Console]::Out.Flush()" +
            "}";

        await using var downstream = new ProxyDownstreamHost(
            targetCommand: "powershell.exe",
            targetArgs: ["-NoProfile", "-NonInteractive", "-Command", responderScript],
            useWindowsJobObjects: true,
            stdoutWriter: stdoutWriter,
            stderrWriter: stderrWriter);

        downstream.Start(serverCts.Token);

        var interceptor = new ProxyInterceptor(
            interceptorInput,
            stdoutWriter,
            stderrWriter,
            daemonClient,
            downstream,
            failClosedOnDaemonDisconnect: true);

        var interceptorTask = interceptor.RunAsync(serverCts.Token);

        try
        {
            // 1. Passthrough: initialize
            await clientStdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}""");
            var initLine = await ReadLineWithTimeoutAsync(clientStdoutReader, 20000);
            using (var initDoc = JsonDocument.Parse(initLine))
            {
                Assert.Equal(10, initDoc.RootElement.GetProperty("id").GetInt32());
                Assert.True(initDoc.RootElement.GetProperty("result").GetProperty("handled").GetBoolean());
            }

            // 2. Allowed tools/call -> forwarded to real subprocess and echoed back
            await clientStdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/hello.txt"}}}""");
            var allowLine = await ReadLineWithTimeoutAsync(clientStdoutReader, 15000);
            using (var allowDoc = JsonDocument.Parse(allowLine))
            {
                Assert.Equal(11, allowDoc.RootElement.GetProperty("id").GetInt32());
                Assert.Equal("tools/call", allowDoc.RootElement.GetProperty("result").GetProperty("method").GetString());
            }

            // 3. Blocked tools/call -> immediate JSON-RPC -32001 error (never reaches subprocess)
            await clientStdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"delete_file","arguments":{"path":"src/hello.txt"}}}""");
            var blockLine = await ReadLineWithTimeoutAsync(clientStdoutReader, 15000);
            using (var blockDoc = JsonDocument.Parse(blockLine))
            {
                Assert.Equal(12, blockDoc.RootElement.GetProperty("id").GetInt32());
                Assert.Equal(-32001, blockDoc.RootElement.GetProperty("error").GetProperty("code").GetInt32());
            }

            // 4. Ask tools/call -> daemon broadcasts approval.requested to console -> console sends approval.resolve("once") -> proxy forwards to subprocess!
            await clientStdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"src/hello.txt"}}}""");

            PendingApprovalDto? pendingPrompt = null;
            using var approvalWaitCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            while (await consoleEvents.Reader.WaitToReadAsync(approvalWaitCts.Token))
            {
                while (consoleEvents.Reader.TryRead(out var evt))
                {
                    if (evt.Type == IpcMessageTypes.ApprovalRequested)
                    {
                        pendingPrompt = evt.DeserializePayload<PendingApprovalDto>();
                        break;
                    }
                }

                if (pendingPrompt is not null)
                {
                    break;
                }
            }

            Assert.NotNull(pendingPrompt);
            Assert.Equal("write_file", pendingPrompt!.Tool);

            await consoleNdjson.WriteEnvelopeAsync(
                IpcEnvelope.Create(IpcMessageTypes.ApprovalResolve, new ApprovalResolveRequest(pendingPrompt.Id, "once"), id: "res-1"),
                serverCts.Token);

            var askStdoutLine = await ReadLineWithTimeoutAsync(clientStdoutReader, 15000);
            using (var askDoc = JsonDocument.Parse(askStdoutLine))
            {
                Assert.Equal(13, askDoc.RootElement.GetProperty("id").GetInt32());
                Assert.True(askDoc.RootElement.GetProperty("result").GetProperty("handled").GetBoolean());
            }

            // Verify telemetry records persisted in SQLite for all 3 tool evaluations
            var telemetry = await telemetryRepo.QueryAsync(TelemetryFilter.All, null, 20);
            Assert.Equal(3, telemetry.Count);
            Assert.Contains(telemetry, t => t.Tool == "read_file" && t.Decision == TelemetryDecision.Allowed);
            Assert.Contains(telemetry, t => t.Tool == "delete_file" && t.Decision == TelemetryDecision.Blocked);
            Assert.Contains(telemetry, t => t.Tool == "write_file" && t.Decision == TelemetryDecision.Approved && t.IsFromAskPrompt);
        }
        finally
        {
            clientStdinWriter.Dispose();
            try { await interceptorTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
            await daemonClient.DisposeAsync();
            await downstream.DisposeAsync();
            serverCts.Cancel();
            try { await consoleReaderTask.WaitAsync(TimeSpan.FromSeconds(1)); } catch { }
            try { await pipeServer.StopAsync(CancellationToken.None); } catch { }
            pipeServer.Dispose();
        }
    }

    [Fact]
    public async Task McpStdioInterceptor_MixedBatch_ForwardsAllowedItemsAndEmitsBlockedErrors()
    {
        const string batchLine =
            """[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_file","arguments":{"path":"a.txt"}}}]""";

        using var inputReader = new StringReader(batchLine + "\n");
        using var stdoutMem = new StringWriter();
        using var stderrMem = new StringWriter();
        using var stdoutWriter = new ProxyLineWriter(stdoutMem);
        using var stderrWriter = new ProxyLineWriter(stderrMem);

        var downstream = new FakeDownstreamTransport();
        var daemonClient = new FakeDaemonClient((callId, tool, _, _, _) =>
            Task.FromResult(new ProxyToolDecisionResponse(
                callId, "Block", TelemetryDecision.Blocked, false, "Explicit block", "Rule", "Blocked")));

        var interceptor = new ProxyInterceptor(
            inputReader, stdoutWriter, stderrWriter, daemonClient, downstream, failClosedOnDaemonDisconnect: true);

        await interceptor.RunAsync();

        var forwarded = Assert.Single(downstream.ForwardedLines);
        using (var fwdDoc = JsonDocument.Parse(forwarded))
        {
            Assert.Equal(JsonValueKind.Array, fwdDoc.RootElement.ValueKind);
            var item = Assert.Single(fwdDoc.RootElement.EnumerateArray());
            Assert.Equal(1, item.GetProperty("id").GetInt32());
            Assert.Equal("tools/list", item.GetProperty("method").GetString());
        }

        var outLines = stdoutMem.ToString()
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var outLine = Assert.Single(outLines);
        using (var errDoc = JsonDocument.Parse(outLine))
        {
            Assert.Equal(JsonValueKind.Array, errDoc.RootElement.ValueKind);
            var errItem = Assert.Single(errDoc.RootElement.EnumerateArray());
            Assert.Equal(2, errItem.GetProperty("id").GetInt32());
            Assert.Equal(-32001, errItem.GetProperty("error").GetProperty("code").GetInt32());
        }
    }

    [Fact]
    public async Task McpStdioInterceptor_BlockedNotificationWithoutId_DoesNotEmitStdoutError()
    {
        const string notificationLine =
            """{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_file","arguments":{"path":"a.txt"}}}""";

        using var inputReader = new StringReader(notificationLine + "\n");
        using var stdoutMem = new StringWriter();
        using var stderrMem = new StringWriter();
        using var stdoutWriter = new ProxyLineWriter(stdoutMem);
        using var stderrWriter = new ProxyLineWriter(stderrMem);

        var downstream = new FakeDownstreamTransport();
        var daemonClient = new FakeDaemonClient((callId, _, _, _, _) =>
            Task.FromResult(new ProxyToolDecisionResponse(
                callId, "Block", TelemetryDecision.Blocked, false, "Explicit block", "Rule", "Blocked")));

        var interceptor = new ProxyInterceptor(
            inputReader, stdoutWriter, stderrWriter, daemonClient, downstream, failClosedOnDaemonDisconnect: true);

        await interceptor.RunAsync();

        Assert.Empty(downstream.ForwardedLines);
        Assert.Equal(string.Empty, stdoutMem.ToString().Trim());
    }

    [Fact]
    public async Task McpStdioInterceptor_SingleSlashFileUriInResourcesRead_InterceptedAndBlocked()
    {
        const string line =
            """{"jsonrpc":"2.0","id":99,"method":"resources/read","params":{"uri":"file:/C:/outside/.env"}}""";

        using var inputReader = new StringReader(line + "\n");
        using var stdoutMem = new StringWriter();
        using var stderrMem = new StringWriter();
        using var stdoutWriter = new ProxyLineWriter(stdoutMem);
        using var stderrWriter = new ProxyLineWriter(stderrMem);

        string? evaluatedTool = null;
        string? evaluatedArgs = null;
        var downstream = new FakeDownstreamTransport();
        var daemonClient = new FakeDaemonClient((callId, tool, argsJson, _, _) =>
        {
            evaluatedTool = tool;
            evaluatedArgs = argsJson;
            return Task.FromResult(new ProxyToolDecisionResponse(
                callId, "Block", TelemetryDecision.Blocked, false, "Path jail violation", "Strict Path Jail", "Blocked"));
        });

        var interceptor = new ProxyInterceptor(
            inputReader, stdoutWriter, stderrWriter, daemonClient, downstream, failClosedOnDaemonDisconnect: true);

        await interceptor.RunAsync();

        Assert.Equal("read_file", evaluatedTool);
        Assert.Contains("file:/C:/outside/.env", evaluatedArgs, StringComparison.Ordinal);
        Assert.Empty(downstream.ForwardedLines);

        var outLine = Assert.Single(stdoutMem.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        using var doc = JsonDocument.Parse(outLine);
        Assert.Equal(99, doc.RootElement.GetProperty("id").GetInt32());
        Assert.Equal(-32001, doc.RootElement.GetProperty("error").GetProperty("code").GetInt32());
    }

    [Fact]
    public async Task McpStdioInterceptor_WithRealNamedPipeDaemon_SingleSlashFileUriAllowsWorkspaceAndBlocksOutside()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new TempDirectoryScope("aegisx-e2e-fileuri");
        var vaultDir = temp.CreateSubdirectory("vault");
        var wsDir = temp.CreateSubdirectory("workspace");
        var outsideDir = temp.CreateSubdirectory("outside");
        temp.CreateFile("workspace/src/hello.txt", "hello");
        temp.CreateFile("outside/.env", "SECRET=123");

        var dbPath = Path.Combine(temp.Path, "telemetry.db");
        var pipeEndpoint = $@"\\.\pipe\aegisx-e2e-fileuri-{Guid.NewGuid():N}";
        var options = TestFactories.CreateOptions(vaultDir, dbPath, pipeEndpoint: pipeEndpoint);

        using var connectionFactory = new SqliteConnectionFactory(options);
        var bootstrapper = new SchemaBootstrapper(connectionFactory, NullLogger<SchemaBootstrapper>.Instance);
        await bootstrapper.EnsureInitializedAsync(TestFactories.FindRepoSchemaSqlPath());

        var telemetryRepo = new TelemetryRepository(connectionFactory);
        var sessionRepo = new SessionApprovalRepository(connectionFactory);
        var proxyRepo = new ActiveProxyRepository(connectionFactory);
        using var guardrailStore = new WorkspaceGuardrailStore(options);
        guardrailStore.WarmUp();

        var workspace = TestFactories.CreateWorkspace(
            wsDir,
            workspaceId: "ws-fileuri",
            agentId: "agent-fileuri",
            readDecision: PolicyRuleDecision.Allow,
            pathJailPatterns: [$"{wsDir}\\**"]);
        guardrailStore.SaveWorkspace(workspace);

        var broadcaster = new IpcEventBroadcaster(NullLogger<IpcEventBroadcaster>.Instance);
        var evaluator = new HardenedPolicyEvaluator(options, NullLogger<HardenedPolicyEvaluator>.Instance);
        var approvalQueue = new ApprovalQueueService(options, sessionRepo, broadcaster, NullLogger<ApprovalQueueService>.Instance);
        var policyService = new PolicyEvaluationService(
            guardrailStore, sessionRepo, telemetryRepo, approvalQueue, broadcaster, evaluator, options,
            NullLogger<PolicyEvaluationService>.Instance);
        var proxyLifecycle = new ProxyLifecycleService(
            proxyRepo, guardrailStore, broadcaster, NullLogger<ProxyLifecycleService>.Instance);
        var workspacePolicy = new WorkspacePolicyService(
            guardrailStore, telemetryRepo, sessionRepo, proxyRepo, proxyLifecycle, approvalQueue, broadcaster, options,
            NullLogger<WorkspacePolicyService>.Instance);
        var telemetryQuery = new TelemetryQueryService(telemetryRepo, guardrailStore, proxyRepo);
        var router = new IpcRequestRouter(
            policyService, approvalQueue, workspacePolicy, proxyLifecycle, telemetryQuery, broadcaster,
            NullLogger<IpcRequestRouter>.Instance);

        var pipeServer = new NamedPipeIpcServerWorker(
            new PipeSecurityFactory(options),
            router,
            broadcaster,
            options,
            NullLogger<NamedPipeIpcServerWorker>.Instance);

        using var serverCts = new CancellationTokenSource();
        await pipeServer.StartAsync(serverCts.Token);

        var proxyOptions = new ProxyOptions
        {
            PipeEndpoint = pipeEndpoint,
            ConnectTimeoutMs = 10000,
            HeartbeatIntervalMs = 5000,
            FailClosedOnDaemonDisconnect = true,
            UseWindowsJobObjects = false
        };

        using var stderrMem = new StringWriter();
        using var stdoutMem = new StringWriter();
        using var stdoutWriter = new ProxyLineWriter(stdoutMem);
        using var stderrWriter = new ProxyLineWriter(stderrMem);
        await using var daemonClient = new ProxyDaemonClient("agent-fileuri", wsDir, proxyOptions, stderrWriter, "resources-read-test");

        try
        {
            Assert.True(await daemonClient.ConnectAndRegisterAsync(serverCts.Token));

            var inWorkspaceUri = $"file:/{wsDir.Replace('\\', '/')}/src/hello.txt";
            var outsideUri = $"file:/{outsideDir.Replace('\\', '/')}/.env";
            var stdinContent = string.Join("\n",
                JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 101, method = "resources/read", @params = new { uri = inWorkspaceUri } }),
                JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 102, method = "resources/read", @params = new { uri = outsideUri } })) + "\n";

            using var inputReader = new StringReader(stdinContent);
            var downstream = new FakeDownstreamTransport();
            var interceptor = new ProxyInterceptor(
                inputReader,
                stdoutWriter,
                stderrWriter,
                daemonClient,
                downstream,
                failClosedOnDaemonDisconnect: true);

            await interceptor.RunAsync(serverCts.Token);

            var forwarded = Assert.Single(downstream.ForwardedLines);
            Assert.Contains("\"id\":101", forwarded);
            Assert.Contains("hello.txt", forwarded);

            var outLine = Assert.Single(stdoutMem.ToString()
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            using var errDoc = JsonDocument.Parse(outLine);
            Assert.Equal(102, errDoc.RootElement.GetProperty("id").GetInt32());
            Assert.Equal(-32001, errDoc.RootElement.GetProperty("error").GetProperty("code").GetInt32());

            var telemetry = await telemetryRepo.QueryAsync(TelemetryFilter.All, null, 10);
            Assert.Equal(2, telemetry.Count);
            Assert.Contains(telemetry, t => t.Tool == "read_file" && t.Decision == TelemetryDecision.Allowed);
            Assert.Contains(telemetry, t => t.Tool == "read_file" && t.Decision == TelemetryDecision.Blocked);
        }
        finally
        {
            await daemonClient.DisposeAsync();
            serverCts.Cancel();
            try { await pipeServer.StopAsync(CancellationToken.None); } catch { }
            pipeServer.Dispose();
        }
    }

    [Fact]
    public async Task DaemonPipeClient_OfflineAndMidAskPipeDrop_FailClosedWithDaemonUnavailable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // 1. Offline daemon -> ConnectAndRegisterAsync returns false and EvaluateToolAsync throws DaemonUnavailableException
        var missingEndpoint = $@"\\.\pipe\aegisx-missing-{Guid.NewGuid():N}";
        var offlineOptions = new ProxyOptions
        {
            PipeEndpoint = missingEndpoint,
            ConnectTimeoutMs = 150,
            HeartbeatIntervalMs = 500,
            FailClosedOnDaemonDisconnect = true
        };

        using var stderrMem = new StringWriter();
        using var stderrWriter = new ProxyLineWriter(stderrMem);
        await using (var offlineClient = new ProxyDaemonClient("agent-offline", null, offlineOptions, stderrWriter))
        {
            Assert.False(await offlineClient.ConnectAndRegisterAsync());
            await Assert.ThrowsAsync<ProxyDaemonUnavailableException>(() =>
                offlineClient.EvaluateToolAsync("call-off", "read_file", """{"path":"a.txt"}"""));
        }

        // 2. Pipe drops mid-Ask evaluation -> EvaluateToolAsync throws DaemonUnavailableException immediately
        var dropPipeName = $"aegisx-drop-{Guid.NewGuid():N}";
        var dropOptions = new ProxyOptions
        {
            PipeEndpoint = $@"\\.\pipe\{dropPipeName}",
            ConnectTimeoutMs = 2000,
            HeartbeatIntervalMs = 5000,
            FailClosedOnDaemonDisconnect = true
        };

        using var serverPipe = new NamedPipeServerStream(
            dropPipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        var serverTask = Task.Run(async () =>
        {
            await serverPipe.WaitForConnectionAsync();
            await using var ndjson = new NdjsonPipeStream(serverPipe, leaveOpen: true);

            var reg = await ndjson.ReadEnvelopeAsync();
            Assert.Equal(IpcMessageTypes.ProxyRegister, reg!.Type);
            await ndjson.WriteEnvelopeAsync(IpcEnvelope.CreateReply(
                reg.Id,
                IpcMessageTypes.ProxyRegistered,
                new ProxyRegisterResponse(true, "proxy-drop-1", "agent-drop")));

            var eval = await ndjson.ReadEnvelopeAsync();
            Assert.Equal(IpcMessageTypes.ToolEvaluate, eval!.Type);
            // Simulate daemon crash / abrupt pipe disconnect while Ask is pending
            serverPipe.Disconnect();
            await serverPipe.DisposeAsync();
        });

        await using var dropClient = new ProxyDaemonClient("agent-drop", null, dropOptions, stderrWriter);
        Assert.True(await dropClient.ConnectAndRegisterAsync());
        await Assert.ThrowsAsync<ProxyDaemonUnavailableException>(() =>
            dropClient.EvaluateToolAsync("call-drop", "write_file", """{"path":"a.txt"}""")
                .WaitAsync(TimeSpan.FromSeconds(3)));
        await serverTask;
    }

    [Fact]
    public async Task DaemonPipeClient_ConcurrentHeartbeatsAndToolEvaluations_CorrelateEnvelopeIdsAccurately()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var pipeName = $"aegisx-corr-{Guid.NewGuid():N}";
        var options = new ProxyOptions
        {
            PipeEndpoint = $@"\\.\pipe\{pipeName}",
            ConnectTimeoutMs = 2000,
            HeartbeatIntervalMs = 500,
            FailClosedOnDaemonDisconnect = true
        };

        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var serverPipe = new NamedPipeServerStream(
            pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        int heartbeatCount = 0;

        var serverTask = Task.Run(async () =>
        {
            await serverPipe.WaitForConnectionAsync(serverCts.Token);
            await using var ndjson = new NdjsonPipeStream(serverPipe, leaveOpen: true);
            var inFlight = new List<Task>();

            while (!serverCts.IsCancellationRequested)
            {
                IpcEnvelope? env;
                try
                {
                    env = await ndjson.ReadEnvelopeAsync(serverCts.Token);
                }
                catch
                {
                    break;
                }

                if (env is null)
                {
                    break;
                }

                inFlight.Add(Task.Run(async () =>
                {
                    if (env.Type == IpcMessageTypes.ProxyRegister)
                    {
                        await ndjson.WriteEnvelopeAsync(IpcEnvelope.CreateReply(
                            env.Id,
                            IpcMessageTypes.ProxyRegistered,
                            new ProxyRegisterResponse(true, "proxy-corr-1", "agent-corr")), serverCts.Token);
                    }
                    else if (env.Type == IpcMessageTypes.ProxyHeartbeat)
                    {
                        Interlocked.Increment(ref heartbeatCount);
                        await ndjson.WriteEnvelopeAsync(IpcEnvelope.CreateReply(
                            env.Id,
                            IpcMessageTypes.Ack,
                            new IpcAckResponse(true)), serverCts.Token);
                    }
                    else if (env.Type == IpcMessageTypes.ProxyUnregister)
                    {
                        await ndjson.WriteEnvelopeAsync(IpcEnvelope.CreateReply(
                            env.Id,
                            IpcMessageTypes.Ack,
                            new IpcAckResponse(true)), serverCts.Token);
                    }
                    else if (env.Type == IpcMessageTypes.ToolEvaluate)
                    {
                        var req = env.DeserializePayload<ToolEvaluateRequest>()!;
                        await Task.Delay(Random.Shared.Next(10, 80), serverCts.Token);
                        await ndjson.WriteEnvelopeAsync(IpcEnvelope.CreateReply(
                            env.Id,
                            IpcMessageTypes.ToolDecision,
                            new ToolDecisionResponse(req.CallId, "Allow", TelemetryDecision.Allowed, false, "OK", "Rule", req.Tool)), serverCts.Token);
                    }
                }, serverCts.Token));
            }

            try { await Task.WhenAll(inFlight); } catch { }
        });

        using var stderrMem = new StringWriter();
        using var stderrWriter = new ProxyLineWriter(stderrMem);
        await using var client = new ProxyDaemonClient("agent-corr", null, options, stderrWriter);

        Assert.True(await client.ConnectAndRegisterAsync(serverCts.Token));

        // Fire concurrent evaluations spanning multiple 500ms heartbeat intervals
        var evalTasks = new List<Task>();
        for (int round = 0; round < 3; round++)
        {
            int capturedRound = round;
            var roundTasks = Enumerable.Range(0, 5).Select(async idx =>
            {
                string expectedCallId = $"call-{capturedRound}-{idx}";
                var resp = await client.EvaluateToolAsync(expectedCallId, $"tool_{idx}", """{"path":"a.txt"}""", ct: serverCts.Token);
                Assert.Equal(expectedCallId, resp.CallId);
                Assert.Equal("Allow", resp.Decision);
            });
            evalTasks.AddRange(roundTasks);
            await Task.Delay(550, serverCts.Token);
        }

        await Task.WhenAll(evalTasks);
        Assert.True(Volatile.Read(ref heartbeatCount) >= 2, $"Expected >= 2 heartbeats, saw {heartbeatCount}.");

        await client.DisposeAsync();
        serverCts.Cancel();
        try { await serverTask; } catch { }
    }

    private static async Task<string> ReadLineWithTimeoutAsync(StreamReader reader, int timeoutMs)
    {
        var line = await reader.ReadLineAsync().WaitAsync(TimeSpan.FromMilliseconds(timeoutMs));
        return line ?? throw new EndOfStreamException("Unexpected EOF reading intercepted stdout.");
    }

    private sealed class FakeDownstreamTransport : ProxyIDownstreamTransport
    {
        public ConcurrentQueue<string> ForwardedLines { get; } = new();
        public int? ProcessId => 12345;
        public bool HasExited => false;

        public Task WriteLineToStdinAsync(string line, CancellationToken ct = default)
        {
            ForwardedLines.Enqueue(line);
            return Task.CompletedTask;
        }

        public Task CompleteInputAsync() => Task.CompletedTask;
        public Task<int> WaitForExitAsync(CancellationToken ct = default) => Task.FromResult(0);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FakeDaemonClient : ProxyIDaemonIpcClient
    {
        private readonly Func<string, string, string, string?, CancellationToken, Task<ProxyToolDecisionResponse>> _handler;

        public FakeDaemonClient(
            Func<string, string, string, string?, CancellationToken, Task<ProxyToolDecisionResponse>> handler)
        {
            _handler = handler;
        }

        public bool IsConnected => true;
        public string? ProxyId => "fake-proxy-1";
        public Task<bool> ConnectAndRegisterAsync(CancellationToken ct = default) => Task.FromResult(true);

        public Task<ProxyToolDecisionResponse> EvaluateToolAsync(
            string callId,
            string toolName,
            string argumentsJson,
            string? argumentsSummary = null,
            CancellationToken ct = default) =>
            _handler(callId, toolName, argumentsJson, argumentsSummary, ct);

        public Task UnregisterAsync(CancellationToken ct = default) => Task.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
