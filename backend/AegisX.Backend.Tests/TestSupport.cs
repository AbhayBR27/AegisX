using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Native;
using AegisX.Models;
using Microsoft.Extensions.Options;

namespace AegisX.Backend.Tests;

internal sealed class TempDirectoryScope : IDisposable
{
    public string Path { get; }

    public TempDirectoryScope(string? prefix = null)
    {
        var name = $"{prefix ?? "aegisx-test"}-{Guid.NewGuid():N}";
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), name);
        Directory.CreateDirectory(Path);
    }

    public string CreateSubdirectory(string relativePath)
    {
        var full = System.IO.Path.Combine(Path, relativePath);
        Directory.CreateDirectory(full);
        return full;
    }

    public string CreateFile(string relativePath, string content = "sample")
    {
        var full = System.IO.Path.Combine(Path, relativePath);
        var dir = System.IO.Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(full, content, Encoding.UTF8);
        return full;
    }

    public void Dispose()
    {
        // Clean up any reparse points/junctions first without touching external targets.
        try
        {
            if (Directory.Exists(Path))
            {
                foreach (var dir in Directory.EnumerateDirectories(Path, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        var info = new DirectoryInfo(dir);
                        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                        {
                            info.Delete(recursive: false);
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }

        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    Directory.Delete(Path, recursive: true);
                }
                return;
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(50);
            }
            catch (UnauthorizedAccessException) when (attempt < 4)
            {
                Thread.Sleep(50);
            }
            catch
            {
                return;
            }
        }
    }
}

internal sealed class RecordingBroadcaster : IIpcEventBroadcaster
{
    public ConcurrentQueue<(string MessageType, object Payload)> Events { get; } = new();

    public Task BroadcastAsync<T>(string messageType, T payload, CancellationToken ct = default)
    {
        Events.Enqueue((messageType, payload!));
        return Task.CompletedTask;
    }
}

internal sealed class FakeProcessExecutionController : IProcessExecutionController
{
    private readonly Dictionary<int, (string Name, int ParentPid, DateTimeOffset CreateTime, bool IsProtected)> _procs = new();

    public List<int> SuspendedPids { get; } = [];
    public List<int> ResumedPids { get; } = [];
    public List<int> TerminatedPids { get; } = [];
    public List<(int Pid, int? ShellPid, string Message)> WrittenTerminations { get; } = [];

    public void SetProcess(int pid, string name, int parentPid, DateTimeOffset createTimeUtc, bool isProtected)
        => _procs[pid] = (name, parentPid, createTimeUtc, isProtected);

    public void RemoveProcess(int pid) => _procs.Remove(pid);

    public bool IsProtectedProcess(int pid, string? processName = null)
        => pid <= 4 || (_procs.TryGetValue(pid, out var info) && info.IsProtected);

    public bool SuspendProcess(int pid)
    {
        SuspendedPids.Add(pid);
        return true;
    }

    public bool ResumeProcess(int pid)
    {
        ResumedPids.Add(pid);
        return true;
    }

    public bool TerminateProcessTree(int pid, int? fallbackShellPid = null)
    {
        TerminatedPids.Add(pid);
        return true;
    }

    public bool WriteTerminalErrorAndTerminate(int targetPid, int? fallbackShellPid, string message, bool terminateAfterWrite = true)
    {
        if (terminateAfterWrite)
        {
            TerminatedPids.Add(targetPid);
        }
        WrittenTerminations.Add((targetPid, fallbackShellPid, message));
        return true;
    }

    public bool WriteTerminalErrorAndTerminate(int targetPid, IReadOnlyList<int>? childPids, int? fallbackShellPid, string message, bool terminateAfterWrite = true)
    {
        if (terminateAfterWrite)
        {
            TerminatedPids.Add(targetPid);
            if (childPids is not null)
            {
                foreach (int childPid in childPids)
                {
                    if (childPid > 4 && !IsProtectedProcess(childPid))
                    {
                        TerminatedPids.Add(childPid);
                    }
                }
            }
        }
        WrittenTerminations.Add((targetPid, fallbackShellPid, message));
        return true;
    }

    public DateTimeOffset? GetProcessCreateTimeUtc(int pid)
        => _procs.TryGetValue(pid, out var info) ? info.CreateTime : null;

    public int? GetParentPid(int pid)
        => _procs.TryGetValue(pid, out var info) ? info.ParentPid : null;
}

internal sealed class AnonymousPipeDuplex : IDisposable
{
    public AnonymousPipeServerStream ClientToServerRead { get; }
    public AnonymousPipeClientStream ClientToServerWrite { get; }
    public AnonymousPipeServerStream ServerToClientRead { get; }
    public AnonymousPipeClientStream ServerToClientWrite { get; }

    public AnonymousPipeDuplex()
    {
        ClientToServerRead = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.None);
        ClientToServerWrite = new AnonymousPipeClientStream(PipeDirection.Out, ClientToServerRead.ClientSafePipeHandle);

        ServerToClientRead = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.None);
        ServerToClientWrite = new AnonymousPipeClientStream(PipeDirection.Out, ServerToClientRead.ClientSafePipeHandle);
    }

    public void Dispose()
    {
        ClientToServerWrite.Dispose();
        ClientToServerRead.Dispose();
        ServerToClientWrite.Dispose();
        ServerToClientRead.Dispose();
    }
}

internal static class TestFactories
{
    public static IOptions<AegisOptions> CreateOptions(
        string vaultDirectory,
        string telemetryDbPath,
        string? pipeEndpoint = null,
        int approvalTimeoutSeconds = 5,
        bool failClosedOnTimeout = true,
        int regexTimeoutMs = 100)
    {
        var opts = new AegisOptions
        {
            ServiceVersion = "1.4.2-test",
            NamedPipe = new NamedPipeOptions
            {
                Endpoint = pipeEndpoint ?? $@"\\.\pipe\aegisx-test-{Guid.NewGuid():N}",
                MaxConcurrentClients = 16,
                RequireCurrentUserSidAcl = true,
                ApprovalTimeoutSeconds = approvalTimeoutSeconds,
                FailClosedOnTimeout = failClosedOnTimeout
            },
            Storage = new StorageOptions
            {
                VaultDirectory = vaultDirectory,
                TelemetryDatabasePath = telemetryDbPath,
                JournalMode = "WAL",
                TelemetryRetentionDays = 30
            },
            PolicyEngine = new PolicyEngineOptions
            {
                RegexTimeoutMs = regexTimeoutMs,
                BlockAlternateDataStreams = true,
                BlockDevicePaths = true,
                ResolveSymlinksAndJunctions = true
            },
            ProcessSupervisor = new ProcessSupervisorOptions
            {
                UseWindowsJobObjects = true,
                KillProcessTreeOnStop = true,
                HeartbeatIntervalSeconds = 5,
                HeartbeatTimeoutSeconds = 15
            }
        };

        return Options.Create(opts);
    }

    public static ProjectWorkspace CreateWorkspace(
        string workspacePath,
        string? workspaceId = null,
        string? agentId = null,
        bool guardEnabled = true,
        bool guardAttached = true,
        PolicyRuleDecision readDecision = PolicyRuleDecision.Allow,
        PolicyRuleDecision writeDecision = PolicyRuleDecision.Ask,
        PolicyRuleDecision deleteDecision = PolicyRuleDecision.Block,
        PolicyRuleDecision execDecision = PolicyRuleDecision.Ask,
        IEnumerable<string>? pathJailPatterns = null,
        IEnumerable<string>? shellRegexPatterns = null)
    {
        var wsId = workspaceId ?? $"ws-{Guid.NewGuid():N}"[..12];
        var agId = agentId ?? $"agent-{Guid.NewGuid():N}"[..14];

        var agent = new AgentConfig
        {
            Id = agId,
            Name = "Coder Agent",
            ShortName = "Coder",
            ProjectId = wsId,
            ProjectName = "TestProject",
            WorkspacePath = workspacePath,
            GuardAttached = guardAttached,
            Connected = false,
            Permissions =
            [
                new ToolPermission { Tool = "read_file", Scope = "Read workspace files", Decision = readDecision },
                new ToolPermission { Tool = "write_file", Scope = "Write workspace files", Decision = writeDecision },
                new ToolPermission { Tool = "delete_file", Scope = "Delete workspace files", Decision = deleteDecision },
                new ToolPermission { Tool = "list_directory", Scope = "List workspace directory", Decision = readDecision },
                new ToolPermission { Tool = "search_files", Scope = "Search workspace files", Decision = readDecision },
                new ToolPermission { Tool = "execute_command", Scope = "Run shell commands", Decision = execDecision }
            ],
            PathJailPatterns = [.. (pathJailPatterns ?? [$"{workspacePath.TrimEnd('\\')}\\**"])],
            ShellRegexPatterns = [.. (shellRegexPatterns ?? [@"^(rm\s+-rf|del\s+/s|curl.*\|\s*sh)"])]
        };

        return new ProjectWorkspace
        {
            Id = wsId,
            Name = "TestProject",
            Path = workspacePath,
            GuardEnabled = guardEnabled,
            Agents = [agent]
        };
    }

    public static string FindRepoSchemaSqlPath()
    {
        var baseCandidate = Path.Combine(AppContext.BaseDirectory, "config", "schema.sql");
        if (File.Exists(baseCandidate))
        {
            return baseCandidate;
        }

        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "backend", "config", "schema.sql");
            if (File.Exists(candidate))
            {
                return candidate;
            }
            current = current.Parent;
        }

        throw new FileNotFoundException("Could not locate backend/config/schema.sql.");
    }

    public static string FindMcpClientExamplePath()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "backend", "config", "mcp-client.example.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }
            current = current.Parent;
        }

        throw new FileNotFoundException("Could not locate backend/config/mcp-client.example.json.");
    }
}
