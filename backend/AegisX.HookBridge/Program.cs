using System.Diagnostics;
using System.Text;
using AegisX.Daemon.Contracts;

namespace AegisX.HookBridge;

public static class Program
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private const long MaxLogBytes = 2 * 1024 * 1024;

    public static async Task<int> Main(string[] args)
    {
        TryAppendRawLogLine($"{DateTimeOffset.UtcNow:O} | START | pid={Environment.ProcessId} | cwd={Environment.CurrentDirectory} | args=[{string.Join(' ', args)}]");

        Console.InputEncoding = Utf8NoBom;
        Console.OutputEncoding = Utf8NoBom;

        var sw = Stopwatch.StartNew();
        string? stdinJson = null;
        if (Console.IsInputRedirected)
        {
            try
            {
                using var reader = new StreamReader(Console.OpenStandardInput(), Utf8NoBom, detectEncodingFromByteOrderMarks: true);
                stdinJson = await reader.ReadToEndAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        var parsed = HookPayloadParser.Parse(args, stdinJson, Environment.CurrentDirectory);
        if (parsed.ShowHelp)
        {
            await Console.Out.WriteLineAsync("{}").ConfigureAwait(false);
            return 0;
        }

        var request = new PolicyHookEvaluateRequest(
            HookPid: Environment.ProcessId,
            ToolName: parsed.ToolName,
            ArgumentsJson: parsed.ArgumentsJson,
            WorkingDirectory: parsed.WorkingDirectory,
            ArgumentsSummary: parsed.ArgumentsSummary,
            HookSource: parsed.HookSource,
            ParentPidHint: null,
            AgentNameHint: parsed.AgentNameHint,
            TargetPaths: parsed.TargetPaths);

        var decision = await HookDaemonClient.EvaluateAsync(
            parsed.PipeEndpoint,
            request).ConfigureAwait(false);

        var outputJson = HookPayloadParser.FormatOutputForEvent(
            parsed.Client,
            parsed.EventName,
            decision.Decision,
            decision.Reason,
            decision.TriggeredRule);

        sw.Stop();
        var targetsJoined = parsed.TargetPaths.Count > 0
            ? string.Join(", ", parsed.TargetPaths)
            : parsed.WorkingDirectory ?? string.Empty;
        TryAppendRawLogLine(
            $"{DateTimeOffset.UtcNow:O} | RESULT | pid={Environment.ProcessId} | client={parsed.Client} | event={parsed.EventName} | tool={parsed.ToolName} | targets=[{targetsJoined}] | verdict={decision.Decision} | rule={decision.TriggeredRule} | latency={sw.ElapsedMilliseconds}ms | out={outputJson}");

        await Console.Out.WriteLineAsync(outputJson).ConfigureAwait(false);
        return 0;
    }

    private static void TryAppendRawLogLine(string messageLine)
    {
        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                return;
            }

            var logsDir = Path.Combine(localAppData, "AegisX", "logs");
            Directory.CreateDirectory(logsDir);
            var logPath = Path.Combine(logsDir, "hookbridge.log");

            if (File.Exists(logPath) && new FileInfo(logPath).Length > MaxLogBytes)
            {
                File.Move(logPath, $"{logPath}.1", overwrite: true);
            }

            File.AppendAllText(logPath, messageLine + Environment.NewLine, Utf8NoBom);
        }
        catch
        {
        }
    }
}
