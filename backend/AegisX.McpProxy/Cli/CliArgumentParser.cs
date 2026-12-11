using AegisX.McpProxy.Configuration;

namespace AegisX.McpProxy.Cli;

public sealed record McpProxyCommandLineOptions(
    string AgentId,
    string PipeEndpoint,
    string? WorkspacePath,
    string TargetCommand,
    IReadOnlyList<string> TargetArgs,
    McpProxyOptions ProxyOptions);

public sealed record CliParseResult(
    bool Success,
    McpProxyCommandLineOptions? Options,
    string? ErrorMessage,
    bool ShowHelp = false);

public static class CliArgumentParser
{
    public static CliParseResult Parse(string[] args, McpProxyOptions? defaults = null)
    {
        ArgumentNullException.ThrowIfNull(args);

        var proxyOptions = (defaults ?? new McpProxyOptions()).Clone();
        string? agentId = null;
        string? pipeOverride = null;
        string? workspacePath = null;
        string? targetCommand = null;
        var targetArgs = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];

            if (arg == "--")
            {
                for (int j = i + 1; j < args.Length; j++)
                {
                    targetArgs.Add(args[j]);
                }
                break;
            }

            switch (arg)
            {
                case "-h":
                case "--help":
                    return new CliParseResult(false, null, null, ShowHelp: true);

                case "--agent":
                    if (!TryReadOptionValue(args, ref i, "--agent", out var agentVal, out var agentErr))
                    {
                        return new CliParseResult(false, null, agentErr);
                    }
                    agentId = agentVal;
                    break;

                case "--pipe":
                    if (!TryReadOptionValue(args, ref i, "--pipe", out var pipeVal, out var pipeErr))
                    {
                        return new CliParseResult(false, null, pipeErr);
                    }
                    pipeOverride = pipeVal;
                    break;

                case "--scope-sid":
                    proxyOptions.ScopeEndpointByUserSid = true;
                    break;

                case "--workspace":
                    if (!TryReadOptionValue(args, ref i, "--workspace", out var wsVal, out var wsErr))
                    {
                        return new CliParseResult(false, null, wsErr);
                    }
                    workspacePath = wsVal;
                    break;

                case "--log-dir":
                    if (!TryReadOptionValue(args, ref i, "--log-dir", out var logVal, out var logErr))
                    {
                        return new CliParseResult(false, null, logErr);
                    }
                    proxyOptions.LogDirectory = logVal;
                    break;

                case "--target":
                    if (!TryReadOptionValue(args, ref i, "--target", out var targetVal, out var targetErr))
                    {
                        return new CliParseResult(false, null, targetErr);
                    }
                    targetCommand = targetVal;
                    break;

                default:
                    return new CliParseResult(false, null, $"Unknown argument '{arg}'. Use '--' before target command arguments.");
            }
        }

        if (string.IsNullOrWhiteSpace(agentId))
        {
            return new CliParseResult(false, null, "Missing required argument '--agent <agentId>'.");
        }

        if (string.IsNullOrWhiteSpace(targetCommand))
        {
            return new CliParseResult(false, null, "Missing required argument '--target <command>'.");
        }

        if (pipeOverride is not null)
        {
            proxyOptions.PipeEndpoint = pipeOverride;
        }

        if (!proxyOptions.TryValidate(out var validationError))
        {
            return new CliParseResult(false, null, validationError);
        }

        var resolvedPipe = proxyOptions.ResolvePipeEndpoint();
        var resolved = new McpProxyCommandLineOptions(
            AgentId: agentId.Trim(),
            PipeEndpoint: resolvedPipe,
            WorkspacePath: string.IsNullOrWhiteSpace(workspacePath) ? null : workspacePath.Trim(),
            TargetCommand: targetCommand.Trim(),
            TargetArgs: targetArgs,
            ProxyOptions: proxyOptions);

        return new CliParseResult(true, resolved, null);
    }

    public static string FormatUsage() =>
        """
        Usage: AegisX.McpProxy --agent <agentId> --target <command> [--pipe <pipeEndpoint>] [--scope-sid] [--workspace <workspacePath>] [--log-dir <path>] [-- <targetArgs...>]

        Options:
          --agent <agentId>           Required AegisX agent identifier.
          --target <command>          Required downstream MCP server executable/command.
          --pipe <pipeEndpoint>       Optional Windows named pipe endpoint (default: \\.\pipe\aegisx-mcp).
          --scope-sid                 Scope named pipe endpoint to current Windows User SID.
          --workspace <workspacePath> Optional workspace root path metadata.
          --log-dir <path>            Optional diagnostic log directory (default: %LocalAppData%\AegisX\logs).
          -- <targetArgs...>          Trailing arguments forwarded verbatim to <command>.
        """;

    private static bool TryReadOptionValue(
        string[] args,
        ref int index,
        string optionName,
        out string value,
        out string? error)
    {
        if (index + 1 >= args.Length)
        {
            value = string.Empty;
            error = $"Missing value for argument '{optionName}'.";
            return false;
        }

        var next = args[index + 1];
        if (next == "--" || string.IsNullOrWhiteSpace(next))
        {
            value = string.Empty;
            error = $"Missing or empty value for argument '{optionName}'.";
            return false;
        }

        index++;
        value = next;
        error = null;
        return true;
    }
}
