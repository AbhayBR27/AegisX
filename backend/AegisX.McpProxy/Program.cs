using System.Text;
using AegisX.McpProxy.Cli;
using AegisX.McpProxy.Configuration;
using AegisX.McpProxy.Hosting;
using AegisX.McpProxy.Interception;
using AegisX.McpProxy.Ipc;
using AegisX.McpProxy.Transport;
using AegisX.Services;

namespace AegisX.McpProxy;

public static class Program
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static async Task<int> Main(string[] args)
    {
        var baseOptions = McpProxyOptions.LoadFromAppSettings();
        var parseResult = CliArgumentParser.Parse(args, baseOptions);

        if (parseResult.ShowHelp)
        {
            await Console.Error.WriteLineAsync(CliArgumentParser.FormatUsage()).ConfigureAwait(false);
            return 0;
        }

        if (!parseResult.Success || parseResult.Options is null)
        {
            await Console.Error.WriteLineAsync($"AegisX.McpProxy error: {parseResult.ErrorMessage}").ConfigureAwait(false);
            await Console.Error.WriteLineAsync(CliArgumentParser.FormatUsage()).ConfigureAwait(false);
            return 1;
        }

        var cli = parseResult.Options;

        using var stdinReader = new StreamReader(Console.OpenStandardInput(), Utf8NoBom, detectEncodingFromByteOrderMarks: true);
        using var stdoutStreamWriter = new StreamWriter(Console.OpenStandardOutput(), Utf8NoBom)
        {
            AutoFlush = true,
            NewLine = "\n"
        };
        using var stdoutWriter = new SynchronizedLineWriter(stdoutStreamWriter);
        using var stderrWriter = new SynchronizedLineWriter(Console.Error);
        var diagnosticLogger = new ProxyDiagnosticLogger(stderrWriter, cli.ProxyOptions.GetExpandedLogDirectory());

        string commandLine = string.IsNullOrWhiteSpace(Environment.CommandLine)
            ? $"{cli.TargetCommand} {string.Join(' ', cli.TargetArgs)}".Trim()
            : Environment.CommandLine;

        await using var daemonClient = new DaemonPipeClient(
            agentId: cli.AgentId,
            workspacePath: cli.WorkspacePath,
            options: cli.ProxyOptions,
            stderrWriter: stderrWriter,
            commandLine: commandLine);

        McpStdioInterceptor? interceptor = null;

        await using var downstream = new DownstreamProcessHost(
            targetCommand: cli.TargetCommand,
            targetArgs: cli.TargetArgs,
            useWindowsJobObjects: cli.ProxyOptions.UseWindowsJobObjects,
            stdoutWriter: stdoutWriter,
            stderrWriter: stderrWriter,
            workingDirectory: cli.WorkspacePath,
            downstreamLineFilter: (line, ct) =>
                interceptor is not null
                    ? interceptor.FilterDownstreamLineAsync(line, ct)
                    : ValueTask.FromResult<string?>(line));

        var susInspector = new SusToolAndRugPullInspector(cli.ProxyOptions.AllowedNetworkHosts);
        string resolvedPipeEndpoint = cli.ProxyOptions.ResolvePipeEndpoint();
        interceptor = new McpStdioInterceptor(
            input: stdinReader,
            stdoutWriter: stdoutWriter,
            stderrWriter: stderrWriter,
            daemonClient: daemonClient,
            downstream: downstream,
            failClosedOnDaemonDisconnect: cli.ProxyOptions.FailClosedOnDaemonDisconnect,
            susInspector: susInspector,
            enableSusToolInspection: cli.ProxyOptions.EnableSusToolInspection,
            terminateUpstreamOnRugPull: cli.ProxyOptions.TerminateUpstreamOnRugPull,
            diagnosticLogger: diagnosticLogger,
            isCleanExitPassThroughActive: () => DaemonCleanExitState.IsCleanExitPassThroughActive(resolvedPipeEndpoint));

        using var shutdownCts = new CancellationTokenSource();

        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            try
            {
                shutdownCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        };

        Console.CancelKeyPress += cancelHandler;

        try
        {
            bool connected = await daemonClient.ConnectAndRegisterAsync(shutdownCts.Token).ConfigureAwait(false);
            if (!connected)
            {
                bool cleanExitPassThrough = DaemonCleanExitState.IsCleanExitPassThroughActive(resolvedPipeEndpoint);
                await diagnosticLogger.LogWarningAsync(
                    cleanExitPassThrough
                        ? $"AegisX.McpProxy: Daemon exited cleanly at '{cli.PipeEndpoint}'. Tool calls will pass through until daemon restarts."
                        : cli.ProxyOptions.FailClosedOnDaemonDisconnect
                            ? $"AegisX.McpProxy: Warning — daemon unreachable at '{cli.PipeEndpoint}'. Tool calls will fail closed."
                            : $"AegisX.McpProxy: Warning — daemon unreachable at '{cli.PipeEndpoint}'. Running fail-open per configuration.",
                    CancellationToken.None).ConfigureAwait(false);
            }

            try
            {
                downstream.Start(shutdownCts.Token);
            }
            catch (Exception ex)
            {
                await diagnosticLogger.LogErrorAsync(
                    $"AegisX.McpProxy: Failed to start target command '{cli.TargetCommand}': {ex.Message}",
                    CancellationToken.None).ConfigureAwait(false);
                return 1;
            }

            var interceptorTask = interceptor.RunAsync(shutdownCts.Token);
            var downstreamExitTask = downstream.WaitForExitAsync(shutdownCts.Token);

            var completed = await Task.WhenAny(interceptorTask, downstreamExitTask).ConfigureAwait(false);

            if (ReferenceEquals(completed, interceptorTask))
            {
                await interceptorTask.ConfigureAwait(false);

                try
                {
                    return await downstreamExitTask.WaitAsync(TimeSpan.FromSeconds(5), shutdownCts.Token)
                        .ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    await diagnosticLogger.LogWarningAsync(
                        "AegisX.McpProxy: Downstream process did not exit within grace timeout after stdin EOF; terminating via JobObjectHost.",
                        CancellationToken.None).ConfigureAwait(false);
                    shutdownCts.Cancel();
                    downstream.ForceTerminateTree();
                    return 0;
                }
                catch (OperationCanceledException)
                {
                    return 0;
                }
            }
            else
            {
                int exitCode = 0;
                try
                {
                    exitCode = await downstreamExitTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }

                shutdownCts.Cancel();
                try
                {
                    await interceptorTask.WaitAsync(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
                }
                catch
                {
                }

                return exitCode;
            }
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
            await daemonClient.UnregisterAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }
}
