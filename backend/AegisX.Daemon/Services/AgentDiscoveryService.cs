using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Text;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Native;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

/// <summary>
/// Strict, low-latency OS AI agent discovery orchestrator combining:
/// 1) Native PEB/module/TCP inspection via <see cref="KernelProcessGraphService"/> &amp; <see cref="TcpTableReader"/>,
/// 2) Explicit browser/system exclusion and silent NonAiServer filtering on local dev ports,
/// 3) Parent-child tree folding across 60s exited-shim tombstones (1 logical AI agent = 1 UI row),
/// 4) 5-tier project folder attribution via <see cref="ProjectAttributionEngine"/>,
/// 5) Instant Process.EnableRaisingEvents / WaitForExitAsync exit eviction (&lt; 20 ms).
/// </summary>
public sealed class AgentDiscoveryService : IAgentDiscoveryService, IDisposable
{
    private const int MaxManifestBytes = 256 * 1024;
    private static readonly TimeSpan DnsLookupTimeout = TimeSpan.FromMilliseconds(220);
    private static readonly TimeSpan InitialDnsWaitBudget = TimeSpan.FromMilliseconds(45);
    private static readonly TimeSpan DnsCacheTtl = TimeSpan.FromMinutes(5);

    internal const string ArchetypeIde = "Agentic IDE";
    internal const string ArchetypeApp = "Agentic App";
    internal const string ArchetypeCli = "Agentic CLI";
    internal const string ArchetypeMcpServer = "MCP Server";

    private static readonly Dictionary<string, (string DisplayName, string? DefaultCloudProvider, AgentSourceType SourceType, string Archetype)> KnownAiAgents =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["agy"] = ("Antigravity CLI", "Google Gemini / Vertex", AgentSourceType.CLI, ArchetypeCli),
            ["antigravity"] = ("Antigravity", "Google Gemini / Vertex", AgentSourceType.CloudAgent, ArchetypeApp),
            ["antigravityide"] = ("Antigravity IDE", "Google Gemini / Vertex", AgentSourceType.IDE, ArchetypeIde),
            ["claude"] = ("Claude Code", "Anthropic", AgentSourceType.CLI, ArchetypeCli),
            ["cursor"] = ("Cursor Agent", "OpenAI / Anthropic", AgentSourceType.IDE, ArchetypeIde),
            ["windsurf"] = ("Windsurf Agent", "Cloud AI", AgentSourceType.IDE, ArchetypeIde),
            ["trae"] = ("Trae IDE", "Cloud AI", AgentSourceType.IDE, ArchetypeIde),
            ["kiro"] = ("Kiro IDE", "Anthropic", AgentSourceType.IDE, ArchetypeIde),
            ["chatgpt"] = ("ChatGPT Desktop", "OpenAI", AgentSourceType.CloudAgent, ArchetypeApp),
            ["ollama app"] = ("Ollama Desktop", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["jan"] = ("Jan Desktop", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["anythingllm"] = ("AnythingLLM", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["anythingllm desktop"] = ("AnythingLLM", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["msty"] = ("Msty", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["cherry studio"] = ("Cherry Studio", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["cherrystudio"] = ("Cherry Studio", null, AgentSourceType.LocalModel, ArchetypeApp),
            ["hermes"] = ("Hermes Agent", null, AgentSourceType.CLI, ArchetypeCli),
            ["aider"] = ("Aider CLI", null, AgentSourceType.CLI, ArchetypeCli),
            ["cline"] = ("Cline Agent", null, AgentSourceType.CLI, ArchetypeCli),
            ["goose"] = ("Goose Agent", null, AgentSourceType.CLI, ArchetypeCli),
            ["codex"] = ("Codex CLI", "OpenAI", AgentSourceType.CLI, ArchetypeCli),
            ["gemini"] = ("Gemini CLI", "Google Gemini", AgentSourceType.CLI, ArchetypeCli),
            ["opencode"] = ("OpenCode CLI", null, AgentSourceType.CLI, ArchetypeCli),
            ["copilot"] = ("GitHub Copilot CLI", "GitHub Copilot", AgentSourceType.CLI, ArchetypeCli),
            ["gh-copilot"] = ("GitHub Copilot CLI", "GitHub Copilot", AgentSourceType.CLI, ArchetypeCli),
            ["github-copilot-cli"] = ("GitHub Copilot CLI", "GitHub Copilot", AgentSourceType.CLI, ArchetypeCli),
            ["copilot-cli"] = ("GitHub Copilot CLI", "GitHub Copilot", AgentSourceType.CLI, ArchetypeCli),
            ["kiro-cli"] = ("Kiro CLI", "Anthropic", AgentSourceType.CLI, ArchetypeCli),
            ["auggie"] = ("Auggie CLI", "Cloud AI", AgentSourceType.CLI, ArchetypeCli),
            ["amp"] = ("Amp CLI", "Cloud AI", AgentSourceType.CLI, ArchetypeCli),
            ["crush"] = ("Crush CLI", "Cloud AI", AgentSourceType.CLI, ArchetypeCli),
            ["plandex"] = ("Plandex CLI", "Cloud AI", AgentSourceType.CLI, ArchetypeCli),
            ["cursor-agent"] = ("Cursor CLI", "OpenAI / Anthropic", AgentSourceType.CLI, ArchetypeCli),
            ["continue"] = ("Continue CLI", "Cloud AI", AgentSourceType.CLI, ArchetypeCli),
            ["droid"] = ("Droid CLI", "Cloud AI", AgentSourceType.CLI, ArchetypeCli)
        };

    private static readonly Dictionary<string, (string DisplayName, int? DefaultPort, string Archetype)> KnownLocalInferenceRuntimes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["ollama"] = ("Ollama", 11434, ArchetypeCli),
            ["ollama_llama_server"] = ("Ollama", 11434, ArchetypeCli),
            ["lmstudio"] = ("LM Studio", 1234, ArchetypeApp),
            ["lm studio"] = ("LM Studio", 1234, ArchetypeApp),
            ["lms"] = ("LM Studio CLI", 1234, ArchetypeCli),
            ["llama-server"] = ("llama.cpp", 8080, ArchetypeCli),
            ["vllm"] = ("vLLM", 8000, ArchetypeCli),
            ["litellm"] = ("LiteLLM", 8000, ArchetypeCli),
            ["sglang"] = ("SGLang", 8000, ArchetypeCli)
        };

    private static readonly HashSet<string> ConditionalAiIdes = new(StringComparer.OrdinalIgnoreCase)
    {
        "code",
        "code - insiders",
        "zed",
        "idea64",
        "idea",
        "pycharm64",
        "pycharm",
        "rider64",
        "rider",
        "webstorm64",
        "webstorm",
        "goland64",
        "goland",
        "clion64",
        "clion",
        "phpstorm64",
        "phpstorm",
        "rubymine64",
        "rubymine",
        "datagrip64",
        "datagrip",
        "rustrover64",
        "rustrover"
    };

    private static readonly Dictionary<string, string> JetBrainsDisplayNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["idea64"] = "IntelliJ IDEA",
        ["idea"] = "IntelliJ IDEA",
        ["pycharm64"] = "PyCharm",
        ["pycharm"] = "PyCharm",
        ["rider64"] = "Rider",
        ["rider"] = "Rider",
        ["webstorm64"] = "WebStorm",
        ["webstorm"] = "WebStorm",
        ["goland64"] = "GoLand",
        ["goland"] = "GoLand",
        ["clion64"] = "CLion",
        ["clion"] = "CLion",
        ["phpstorm64"] = "PhpStorm",
        ["phpstorm"] = "PhpStorm",
        ["rubymine64"] = "RubyMine",
        ["rubymine"] = "RubyMine",
        ["datagrip64"] = "DataGrip",
        ["datagrip"] = "DataGrip",
        ["rustrover64"] = "RustRover",
        ["rustrover"] = "RustRover"
    };

    private static readonly string[] JetBrainsAiIndicators =
    [
        "jetbrains-ai",
        "ai-assistant",
        "github.copilot",
        "continue",
        "cody",
        "tabnine",
        "junie"
    ];

    private static readonly string[] VsCodeAiExtensionIndicators =
    [
        "github.copilot",
        "copilot-chat",
        "copilot-language-server",
        "saoudrizwan.claude-dev",
        "claude-dev",
        "rooveterinaryinc.roo-cline",
        "roo-cline",
        "roo-code",
        "continue.continue",
        "continuedev",
        "codeium",
        "sourcegraph.cody",
        "kilocode",
        "augmentcode"
    ];

    private static readonly string[] ZedAiIndicators =
    [
        "zed-assistant",
        "assistant",
        "copilot",
        "anthropic",
        "openai",
        "claude",
        "gemini-assistant",
        "--ai"
    ];

    private static readonly HashSet<string> AllInspectableAiExecutables = new(
        KnownAiAgents.Keys
            .Concat(KnownLocalInferenceRuntimes.Keys)
            .Concat(ConditionalAiIdes)
            .Concat(["gh", "q"]),
        StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ExcludedBehavioralCliTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "dotnet",
        "msbuild",
        "testhost",
        "vstest.console",
        "git",
        "ssh",
        "scp",
        "sftp",
        "gh",
        "csc",
        "vbc",
        "link",
        "cl",
        "cmake",
        "ninja",
        "make",
        "curl",
        "wget",
        "winget",
        "nuget"
    };

    private static readonly Dictionary<int, string> DedicatedInferencePorts = new()
    {
        [11434] = "Ollama",
        [1234] = "LM Studio"
    };

    private static readonly Dictionary<int, string> ConditionalInferencePorts = new()
    {
        [8080] = "llama.cpp",
        [8000] = "vLLM"
    };

    private static readonly HashSet<string> ShellWrapperExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd",
        "pwsh",
        "powershell",
        "bash",
        "sh",
        "zsh",
        "wsl"
    };

    private static readonly string[] NonAiServerProcessNames =
    [
        "postgres",
        "mysqld",
        "mongod",
        "redis-server",
        "nginx",
        "httpd",
        "caddy",
        "traefik",
        "iisexpress",
        "w3wp"
    ];

    private static readonly string[] NonAiServerCmdIndicators =
    [
        "next dev",
        "next start",
        "next-server",
        "vite",
        "react-scripts",
        "webpack-dev-server",
        "astro dev",
        "nuxt",
        "remix",
        "express",
        "fastify",
        "nestjs",
        "nodemon",
        "ts-node-dev",
        "uvicorn",
        "fastapi",
        "django",
        "manage.py runserver",
        "flask run",
        "gunicorn",
        "waitress",
        "tornado",
        "aiohttp",
        "kestrel",
        "dotnet watch",
        "dotnet run",
        "spring-boot",
        "tomcat",
        "jetty",
        "http.server",
        "php -s",
        "artisan serve",
        "postgres",
        "redis"
    ];

    private static readonly (string DomainSuffix, string ProviderName)[] CloudAiApiDomains =
    [
        ("generativelanguage.googleapis.com", "Google Gemini"),
        ("aiplatform.googleapis.com", "Google Vertex AI"),
        (".aiplatform.googleapis.com", "Google Vertex AI"),
        ("daily-cloudcode-pa.googleapis.com", "Google Gemini"),
        ("api.openai.com", "OpenAI"),
        ("api.anthropic.com", "Anthropic"),
        ("api.x.ai", "xAI / Grok"),
        ("api.groq.com", "Groq"),
        ("openrouter.ai", "OpenRouter"),
        (".openrouter.ai", "OpenRouter"),
        ("api.githubcopilot.com", "GitHub Copilot"),
        ("api.individual.githubcopilot.com", "GitHub Copilot"),
        ("api.business.githubcopilot.com", "GitHub Copilot"),
        ("api.enterprise.githubcopilot.com", "GitHub Copilot"),
        ("copilot-proxy.githubusercontent.com", "GitHub Copilot"),
        (".githubcopilot.com", "GitHub Copilot"),
        (".openai.azure.com", "Azure OpenAI"),
        (".cognitiveservices.azure.com", "Azure OpenAI"),
        ("api.mistral.ai", "Mistral"),
        ("api.deepseek.com", "DeepSeek"),
        ("api.together.xyz", "Together AI"),
        ("api.fireworks.ai", "Fireworks AI"),
        ("api.cohere.com", "Cohere")
    ];

    private static readonly string[] WorkspaceMarkerFilesOrDirs =
    [
        ".gemini",
        ".claude",
        ".cursor",
        ".mcp.json",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md"
    ];

    private static readonly string[] AiSdkIndicators =
    [
        "@google/genai",
        "@google/generative-ai",
        "google-generativeai",
        "openai",
        "@anthropic-ai/sdk",
        "anthropic",
        "langchain",
        "@modelcontextprotocol/sdk",
        "\"mcp\"",
        "ollama",
        "xai-sdk",
        "crewai",
        "autogen",
        "groq",
        "litellm"
    ];

    private sealed record CachedDnsEntry(string? HostName, DateTimeOffset ExpiresUtc);

    internal sealed record TcpConnectionSample(
        int Pid,
        uint State,
        IPAddress LocalAddress,
        int LocalPort,
        IPAddress RemoteAddress,
        int RemotePort)
    {
        internal Native.TcpConnectionSample ToNative() =>
            new(Pid, State, LocalAddress, LocalPort, RemoteAddress, RemotePort);

        internal static TcpConnectionSample FromNative(Native.TcpConnectionSample s) =>
            new(s.Pid, s.State, s.LocalAddress, s.LocalPort, s.RemoteAddress, s.RemotePort);
    }

    internal sealed record ProcessSample(
        int Pid,
        string ProcessName,
        string? CommandLine,
        string? MainModulePath,
        DateTimeOffset? StartTimeUtc = null,
        string? PebWorkingDirectory = null,
        int? ParentPid = null,
        IReadOnlyDictionary<string, string>? ProjectEnvVars = null,
        IReadOnlyList<string>? LoadedAiModules = null,
        string? WindowTitle = null)
    {
        internal ProcessGraphNode ToGraphNode() => new(
            Pid: Pid,
            ProcessName: KernelProcessGraphService.NormalizeProcessName(ProcessName),
            CommandLine: CommandLine,
            MainModulePath: MainModulePath,
            StartTimeUtc: StartTimeUtc ?? DateTimeOffset.MinValue,
            PebWorkingDirectory: PebWorkingDirectory,
            ParentPid: ParentPid,
            ProjectEnvVars: ProjectEnvVars ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            LoadedAiModules: LoadedAiModules ?? Array.Empty<string>(),
            WindowTitle: WindowTitle);

        internal static ProcessSample FromGraphNode(ProcessGraphNode node) => new(
            Pid: node.Pid,
            ProcessName: node.ProcessName,
            CommandLine: node.CommandLine,
            MainModulePath: node.MainModulePath,
            StartTimeUtc: node.StartTimeUtc,
            PebWorkingDirectory: node.PebWorkingDirectory,
            ParentPid: node.ParentPid,
            ProjectEnvVars: node.ProjectEnvVars,
            LoadedAiModules: node.LoadedAiModules,
            WindowTitle: node.WindowTitle);
    }

    internal sealed record DetectedAgentRecord(
        int Pid,
        DateTimeOffset StartTimeUtc,
        string AgentName,
        string ProcessName,
        AgentSourceType SourceType,
        string ProviderOrPort,
        string? WorkingDirectory,
        DetectedAgentDto Dto,
        string UpdateSignature);

    private sealed class TrackedProcessMonitor : IDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private Process? _process;
        private int _disposed;

        public TrackedProcessMonitor(int pid, DateTimeOffset startTimeUtc, Process process)
        {
            Pid = pid;
            StartTimeUtc = startTimeUtc;
            _process = process;
        }

        public int Pid { get; }
        public DateTimeOffset StartTimeUtc { get; }
        public CancellationToken Token => _cts.Token;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try { _cts.Cancel(); } catch { }
            try { _process?.Dispose(); } catch { }
            _process = null;
            _cts.Dispose();
        }
    }

    private enum ProcessRole
    {
        PrimaryAgent,
        InternalHelper,
        McpServer
    }

    private sealed record AgentClassification(
        ProcessSample Process,
        string CleanName,
        string DisplayName,
        AgentSourceType SourceType,
        string AgentArchetype,
        ProcessRole Role,
        string VendorEcosystem,
        AgentRuntimeKind RuntimeKind,
        string? CloudProvider,
        string? LocalRuntime,
        string ProviderOrPort,
        SortedSet<int> LocalPorts,
        HashSet<string> RemoteEndpoints,
        string? WorkingDirectory,
        bool IsElectronHelper,
        bool IsMcpServerChild,
        string? McpServerLabel,
        ActiveProxyRecord? MatchingProxy,
        ProjectWorkspace? MatchedWorkspace,
        AgentConfig? MatchedAgent,
        bool IsGuarded,
        bool IsNonAiServer,
        bool IsAiCandidate,
        bool IsPassiveChatOnly = false);

    private readonly IActiveProxyRepository _proxyRepository;
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly IRuleSnapshotCache? _ruleCache;
    private readonly KernelProcessGraphService _processGraph;
    private readonly ProjectAttributionEngine _attributionEngine;
    private readonly DesktopAppTaskTracker _taskTracker;
    private readonly PeSubsystemReader _peSubsystem;
    private readonly bool _ownsTaskTracker;
    private readonly ILogger<AgentDiscoveryService> _logger;

    private const int MaxDnsCacheEntries = 1024;

    private readonly SemaphoreSlim _scanGate = new(1, 1);
    private readonly ConcurrentDictionary<IPAddress, CachedDnsEntry> _dnsCache = new();
    private readonly ConcurrentDictionary<IPAddress, byte> _inFlightDnsLookups = new();
    private readonly ConcurrentDictionary<int, DetectedAgentRecord> _activeAgents = new();
    private readonly ConcurrentDictionary<int, TrackedProcessMonitor> _exitMonitors = new();
    private readonly ConcurrentDictionary<int, byte> _suppressedNonAiPids = new();
    private readonly object _snapshotSync = new();

    private IReadOnlyList<ProcessSample> _lastProcessSamples = Array.Empty<ProcessSample>();
    private IReadOnlyList<TcpConnectionSample> _lastTcpSamples = Array.Empty<TcpConnectionSample>();
    private IReadOnlyDictionary<IPAddress, string> _lastRemoteHosts = new Dictionary<IPAddress, string>();
    private bool _hasCompletedInitialScan;
    private int _disposed;

    private DetectedAgentsSnapshotDto _cachedSnapshot = new(
        Agents: Array.Empty<DetectedAgentDto>(),
        WorkspaceSuggestions: Array.Empty<DetectedWorkspaceSuggestionDto>(),
        ScannedAtUtc: DateTimeOffset.UtcNow);

    public AgentDiscoveryService(
        IActiveProxyRepository proxyRepository,
        IWorkspaceGuardrailStore guardrailStore,
        ILogger<AgentDiscoveryService> logger,
        IRuleSnapshotCache? ruleCache = null,
        KernelProcessGraphService? processGraph = null,
        ProjectAttributionEngine? attributionEngine = null,
        DesktopAppTaskTracker? taskTracker = null,
        Func<string?, PeSubsystemKind>? subsystemInspector = null)
    {
        _proxyRepository = proxyRepository ?? throw new ArgumentNullException(nameof(proxyRepository));
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _ruleCache = ruleCache;
        _processGraph = processGraph ?? new KernelProcessGraphService();
        _attributionEngine = attributionEngine ?? new ProjectAttributionEngine();
        _ownsTaskTracker = taskTracker is null;
        _taskTracker = taskTracker ?? new DesktopAppTaskTracker();
        _peSubsystem = new PeSubsystemReader(subsystemInspector);
    }

    public event Action<DetectedAgentDto>? AgentStarted;
    public event Action<DetectedAgentDto>? AgentUpdated;
    public event Action<AgentExitedEvent>? AgentExited;

    public bool HasCompletedInitialScan => Volatile.Read(ref _hasCompletedInitialScan);

    public DetectedAgentsSnapshotDto GetCachedSnapshot()
    {
        lock (_snapshotSync)
        {
            return _cachedSnapshot;
        }
    }

    public async Task<DetectedAgentsSnapshotDto> ScanAsync(CancellationToken ct = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return GetCachedSnapshot();
        }

        List<DetectedAgentDto> startedEvents;
        List<DetectedAgentDto> updatedEvents;
        List<AgentExitedEvent> exitedEvents;
        DetectedAgentsSnapshotDto snapshot;

        await _scanGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var activeProxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
            var workspaces = GetRegisteredWorkspaces();

            IReadOnlyList<TcpConnectionSample> tcpSamples = [];
            if (OperatingSystem.IsWindows())
            {
                tcpSamples = TcpTableReader.CaptureExtendedTcpTableSafe()
                    .Select(TcpConnectionSample.FromNative)
                    .ToList();
            }

            var remoteHosts = await ResolveCloudRemoteHostsAsync(tcpSamples, !_hasCompletedInitialScan, ct).ConfigureAwait(false);
            var processes = OperatingSystem.IsWindows()
                ? _processGraph.CaptureLiveGraph(AllInspectableAiExecutables)
                    .Select(ProcessSample.FromGraphNode)
                    .ToList()
                : CaptureManagedProcessesFallbackSafe();

            _lastTcpSamples = tcpSamples;
            _lastRemoteHosts = remoteHosts;
            _lastProcessSamples = processes;

            snapshot = AnalyzeSystemState(
                activeProxies,
                workspaces,
                processes,
                tcpSamples,
                remoteHosts,
                DateTimeOffset.UtcNow,
                isLiveOsScan: true);

            ReconcileActiveAgentsLocked(
                snapshot,
                processes,
                attachExitWatchers: true,
                out startedEvents,
                out updatedEvents,
                out exitedEvents);

            CommitCachedSnapshot(snapshot);
            Volatile.Write(ref _hasCompletedInitialScan, true);
        }
        finally
        {
            _scanGate.Release();
        }

        EmitDeltaEvents(startedEvents, updatedEvents, exitedEvents);
        return snapshot;
    }

    public async Task RefreshGuardedStateAsync(CancellationToken ct = default)
    {
        if (Volatile.Read(ref _disposed) != 0 || !_hasCompletedInitialScan)
        {
            return;
        }

        List<DetectedAgentDto> startedEvents;
        List<DetectedAgentDto> updatedEvents;
        List<AgentExitedEvent> exitedEvents;

        await _scanGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var activeProxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
            var workspaces = GetRegisteredWorkspaces();
            var processes = _lastProcessSamples;
            var tcpSamples = _lastTcpSamples;
            var remoteHosts = _lastRemoteHosts;

            var snapshot = AnalyzeSystemState(
                activeProxies,
                workspaces,
                processes,
                tcpSamples,
                remoteHosts,
                DateTimeOffset.UtcNow,
                isLiveOsScan: false);

            ReconcileActiveAgentsLocked(
                snapshot,
                processes,
                attachExitWatchers: false,
                out startedEvents,
                out updatedEvents,
                out exitedEvents);

            CommitCachedSnapshot(snapshot);
        }
        finally
        {
            _scanGate.Release();
        }

        EmitDeltaEvents(startedEvents, updatedEvents, exitedEvents);
    }

    private void CommitCachedSnapshot(DetectedAgentsSnapshotDto snapshot)
    {
        lock (_snapshotSync)
        {
            _cachedSnapshot = snapshot;
        }

        var agentPids = new List<int>();
        foreach (var agent in snapshot.Agents)
        {
            if (agent.Pid > 4)
            {
                agentPids.Add(agent.Pid);
            }

            if (agent.ChildPids is not null)
            {
                foreach (var childPid in agent.ChildPids)
                {
                    if (childPid > 4 && childPid != agent.ShellPid)
                    {
                        agentPids.Add(childPid);
                    }
                }
            }
        }

        _processGraph.UpdateActiveAgentPids(agentPids);
    }

    internal DetectedAgentsSnapshotDto ReconcileSimulatedState(
        IReadOnlyList<ActiveProxyRecord> activeProxies,
        IReadOnlyList<ProjectWorkspace> workspaces,
        IReadOnlyList<ProcessSample> processes,
        IReadOnlyList<TcpConnectionSample> tcpSamples,
        IReadOnlyDictionary<IPAddress, string> resolvedRemoteHosts,
        DateTimeOffset nowUtc,
        bool attachExitWatchers = false)
    {
        _processGraph.SyncSimulatedGraph(processes.Select(p => p.ToGraphNode()).ToList(), nowUtc);

        var snapshot = AnalyzeSystemState(
            activeProxies,
            workspaces,
            processes,
            tcpSamples,
            resolvedRemoteHosts,
            nowUtc,
            isLiveOsScan: false);

        _lastProcessSamples = processes;
        _lastTcpSamples = tcpSamples;
        _lastRemoteHosts = resolvedRemoteHosts;

        ReconcileActiveAgentsLocked(
            snapshot,
            processes,
            attachExitWatchers: attachExitWatchers,
            out var startedEvents,
            out var updatedEvents,
            out var exitedEvents);

        CommitCachedSnapshot(snapshot);

        Volatile.Write(ref _hasCompletedInitialScan, true);
        EmitDeltaEvents(startedEvents, updatedEvents, exitedEvents);
        return snapshot;
    }

    internal DetectedAgentsSnapshotDto AnalyzeSystemState(
        IReadOnlyList<ActiveProxyRecord> activeProxies,
        IReadOnlyList<ProjectWorkspace> workspaces,
        IReadOnlyList<ProcessSample> processes,
        IReadOnlyList<TcpConnectionSample> tcpSamples,
        IReadOnlyDictionary<IPAddress, string> resolvedRemoteHosts,
        DateTimeOffset nowUtc,
        bool isLiveOsScan = false)
    {
        var proxyByPid = activeProxies
            .GroupBy(p => p.Pid)
            .ToDictionary(g => g.Key, g => g.First());

        var socketsByPid = tcpSamples
            .GroupBy(s => s.Pid)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<TcpConnectionSample>)g.ToList());

        var processByPid = new Dictionary<int, ProcessSample>();
        var liveNodesByPid = new Dictionary<int, ProcessGraphNode>();
        var parentByPid = new Dictionary<int, int>();
        var childrenByPid = new Dictionary<int, List<int>>();

        foreach (var proc in processes)
        {
            processByPid[proc.Pid] = proc;
            liveNodesByPid[proc.Pid] = proc.ToGraphNode();
            if (proc.ParentPid is > 0)
            {
                parentByPid[proc.Pid] = proc.ParentPid.Value;
                if (!childrenByPid.TryGetValue(proc.ParentPid.Value, out var kids))
                {
                    kids = [];
                    childrenByPid[proc.ParentPid.Value] = kids;
                }
                kids.Add(proc.Pid);
            }
        }

        foreach (var proxy in activeProxies)
        {
            if (proxy.ParentPid is > 0 && !parentByPid.ContainsKey(proxy.Pid))
            {
                parentByPid[proxy.Pid] = proxy.ParentPid.Value;
                if (!childrenByPid.TryGetValue(proxy.ParentPid.Value, out var kids))
                {
                    kids = [];
                    childrenByPid[proxy.ParentPid.Value] = kids;
                }
                kids.Add(proxy.Pid);
            }
        }

        // Clean up stale suppressed PIDs not seen in current sweep.
        foreach (var suppressedPid in _suppressedNonAiPids.Keys)
        {
            if (!processByPid.ContainsKey(suppressedPid))
            {
                _suppressedNonAiPids.TryRemove(suppressedPid, out _);
            }
        }

        // Pre-scan listening local LLM inference ports so terminal CLI clients connecting via loopback
        // to confirmed local models (Ollama, LM Studio, llama.cpp, vLLM, etc.) are detected accurately
        // without false-matching ordinary localhost dev servers.
        var activeLocalInferencePorts = CollectConfirmedInferenceListeningPorts(
            processes,
            socketsByPid,
            _peSubsystem);

        // First pass: classify each individual process strictly and suppress browsers/system/non-AI web servers.
        var classifiedByPid = new Dictionary<int, AgentClassification>();
        foreach (var proc in processes)
        {
            socketsByPid.TryGetValue(proc.Pid, out var procSockets);
            proxyByPid.TryGetValue(proc.Pid, out var matchingProxy);

            var classified = ClassifySingleProcess(
                proc,
                procSockets,
                matchingProxy,
                workspaces,
                resolvedRemoteHosts,
                processByPid,
                parentByPid,
                childrenByPid,
                proxyByPid,
                activeLocalInferencePorts,
                _peSubsystem);

            if (classified.IsNonAiServer)
            {
                _suppressedNonAiPids[proc.Pid] = 0;
                continue;
            }

            _suppressedNonAiPids.TryRemove(proc.Pid, out _);
            if (classified.IsAiCandidate)
            {
                classifiedByPid[proc.Pid] = classified;
            }
        }

        // Incorporate ActiveProxyRecord PIDs whose host process is registered over pipe.
        foreach (var proxy in activeProxies)
        {
            if (classifiedByPid.ContainsKey(proxy.Pid))
            {
                continue;
            }

            var ws = workspaces.FirstOrDefault(w => string.Equals(w.Id, proxy.WorkspaceId, StringComparison.OrdinalIgnoreCase));
            var ag = ws?.Agents.FirstOrDefault(a => string.Equals(a.Id, proxy.AgentId, StringComparison.OrdinalIgnoreCase));

            var proxySample = processByPid.TryGetValue(proxy.Pid, out var existingProc)
                ? existingProc
                : new ProcessSample(proxy.Pid, "AegisX.McpProxy", null, null, proxy.StartedUtc, ws?.Path, proxy.ParentPid);

            classifiedByPid[proxy.Pid] = new AgentClassification(
                Process: proxySample,
                CleanName: "aegisx.mcpproxy",
                DisplayName: ag?.Name ?? proxy.AgentId ?? "aegisx-mcpproxy",
                SourceType: AgentSourceType.CLI,
                AgentArchetype: ArchetypeMcpServer,
                Role: ProcessRole.McpServer,
                VendorEcosystem: InferVendorEcosystem("aegisx.mcpproxy", "aegisx.mcpproxy", proxySample.CommandLine, null, new HashSet<string>(), ag?.Name ?? proxy.AgentId ?? "aegisx-mcpproxy"),
                RuntimeKind: AgentRuntimeKind.Local,
                CloudProvider: null,
                LocalRuntime: "AegisX.McpProxy",
                ProviderOrPort: "MCP Proxy",
                LocalPorts: new SortedSet<int>(),
                RemoteEndpoints: new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                WorkingDirectory: ws?.Path,
                IsElectronHelper: false,
                IsMcpServerChild: true,
                McpServerLabel: !string.IsNullOrWhiteSpace(ag?.Name)
                    ? ag!.Name
                    : !string.IsNullOrWhiteSpace(proxy.AgentId)
                        ? proxy.AgentId
                        : "aegisx-mcpproxy",
                MatchingProxy: proxy,
                MatchedWorkspace: ws,
                MatchedAgent: ag,
                IsGuarded: true,
                IsNonAiServer: false,
                IsAiCandidate: true);
        }

        // Conditional IDE promotion (VS Code / Zed): promote ONLY when an active AI extension/assistant exists
        // on non-shell descendants (plain editors and integrated-terminal CLIs alone do NOT promote Code/Zed).
        PromoteConditionalAiIdes(
            processByPid,
            childrenByPid,
            socketsByPid,
            resolvedRemoteHosts,
            workspaces,
            classifiedByPid);

        // Collapse shell & launcher wrapper chains (e.g. pwsh -> cmd.exe /c -> npx/node wrapper -> CLI binary)
        // into the single owning AI agent while keeping wrapper PIDs intact in parentByPid/liveNodesByPid for lineage.
        CollapseRedundantWrapperParents(
            classifiedByPid,
            processByPid,
            parentByPid,
            out var wrapperPidsBySurvivor,
            out var survivorByRemovedWrapperPid);

        // Second pass: fold child MCP servers & Electron helpers across live links + 60s shim tombstones into 1 parent row.
        var rootChildren = new Dictionary<int, List<AgentClassification>>();
        var rootCandidates = new Dictionary<int, AgentClassification>();

        foreach (var kvp in classifiedByPid)
        {
            int pid = kvp.Key;
            var item = kvp.Value;

            int rootPid = FindFoldingRootPid(pid, item, parentByPid, classifiedByPid, processByPid, survivorByRemovedWrapperPid);
            if (rootPid != pid && classifiedByPid.TryGetValue(rootPid, out var rootItem))
            {
                if (!rootChildren.TryGetValue(rootPid, out var children))
                {
                    children = [];
                    rootChildren[rootPid] = children;
                }
                children.Add(item);
                rootCandidates[rootPid] = rootItem;
            }
            else
            {
                rootCandidates[pid] = item;
            }
        }

        var workspaceCandidatePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ws in workspaces)
        {
            if (!string.IsNullOrWhiteSpace(ws.Path))
            {
                workspaceCandidatePaths.Add(ws.Path);
            }
        }

        var groupedAgents = new Dictionary<string, DetectedAgentDto>(StringComparer.OrdinalIgnoreCase);
        var sessionMetaByKey = new Dictionary<string, (AgentClassification Root, string VendorEcosystem)>(StringComparer.OrdinalIgnoreCase);

        // Emit PrimaryAgent rows first (with attached children folded), then fold/suppress detached InternalHelpers and McpServers.
        var orderedRootEntries = rootCandidates
            .OrderBy(k => k.Value.Role == ProcessRole.PrimaryAgent ? 0 : k.Value.Role == ProcessRole.InternalHelper ? 1 : 2)
            .ThenBy(k => k.Key)
            .ToList();

        foreach (var (rootPid, root) in orderedRootEntries)
        {
            rootChildren.TryGetValue(rootPid, out var foldedChildren);
            foldedChildren ??= [];

            var childPidSet = foldedChildren.Select(c => c.Process.Pid).ToHashSet();
            if (wrapperPidsBySurvivor.TryGetValue(rootPid, out var absorbedWrapperPids))
            {
                foreach (int wPid in absorbedWrapperPids)
                {
                    childPidSet.Add(wPid);
                }
            }
            childPidSet.Remove(rootPid);
            var childPids = childPidSet.OrderBy(p => p).ToList();
            var mcpChildPids = foldedChildren
                .Where(c => c.Role == ProcessRole.McpServer || c.IsMcpServerChild)
                .Select(c => c.Process.Pid)
                .Distinct()
                .OrderBy(p => p)
                .ToList();
            var localPorts = new SortedSet<int>(root.LocalPorts);
            var remoteEndpoints = new HashSet<string>(root.RemoteEndpoints, StringComparer.OrdinalIgnoreCase);
            var cloudProviders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var localRuntimes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            AddSplitValues(root.CloudProvider, cloudProviders);
            AddSplitValues(root.LocalRuntime, localRuntimes);

            var mcpServers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (root.IsMcpServerChild && !string.IsNullOrWhiteSpace(root.McpServerLabel))
            {
                mcpServers.Add(root.McpServerLabel);
            }

            ActiveProxyRecord? effectiveProxy = root.MatchingProxy;
            var childCommandLines = new List<string>();
            var childWorkingDirectories = new List<string?>();

            foreach (var child in foldedChildren)
            {
                foreach (var port in child.LocalPorts) localPorts.Add(port);
                foreach (var ep in child.RemoteEndpoints) remoteEndpoints.Add(ep);
                AddSplitValues(child.CloudProvider, cloudProviders);

                if (!string.IsNullOrWhiteSpace(child.Process.PebWorkingDirectory))
                {
                    childWorkingDirectories.Add(child.Process.PebWorkingDirectory);
                }
                if (!string.IsNullOrWhiteSpace(child.WorkingDirectory))
                {
                    childWorkingDirectories.Add(child.WorkingDirectory);
                }

                if (child.IsMcpServerChild)
                {
                    if (!string.IsNullOrWhiteSpace(child.McpServerLabel))
                    {
                        mcpServers.Add(child.McpServerLabel);
                    }
                    if (!string.IsNullOrWhiteSpace(child.Process.CommandLine))
                    {
                        childCommandLines.Add(child.Process.CommandLine);
                    }
                }

                effectiveProxy ??= child.MatchingProxy;
            }

            var lineage = _processGraph.ResolveTerminalAndShellLineage(rootPid, liveNodesByPid, parentByPid, refreshLivePeb: isLiveOsScan);
            var attribution = _attributionEngine.Resolve(
                pid: rootPid,
                commandLine: root.Process.CommandLine,
                pebWorkingDirectory: root.Process.PebWorkingDirectory,
                projectEnvVars: root.Process.ProjectEnvVars,
                lineage: lineage,
                matchingProxy: effectiveProxy,
                childCommandLines: childCommandLines,
                registeredWorkspaces: workspaces,
                allowLiveHandleInspection: isLiveOsScan,
                childWorkingDirectories: childWorkingDirectories);

            string? fallbackRootDir = !string.IsNullOrWhiteSpace(root.WorkingDirectory) &&
                                      !ProjectAttributionEngine.IsPoisonedOrNonProjectPath(root.WorkingDirectory, workspaces)
                ? ProjectAttributionEngine.CanonicalizeDirectory(root.WorkingDirectory)
                : null;

            string? workingDir = attribution.ProjectPath ?? fallbackRootDir;
            string? attributionSource = attribution.AttributionSource;
            string? hostAppName = null;
            string? innerTaskAgent = null;
            string? activeTaskName = null;

            if (string.Equals(root.AgentArchetype, ArchetypeApp, StringComparison.Ordinal) ||
                (string.Equals(root.AgentArchetype, ArchetypeIde, StringComparison.Ordinal) &&
                 string.IsNullOrWhiteSpace(workingDir)))
            {
                string? desktopAppKind = DesktopAppTaskTracker.MapBinaryToAppKind(root.CleanName);

                if (desktopAppKind is not null)
                {
                    var childTaskProcs = CollectNonHelperDescendants(rootPid, childrenByPid, processByPid, foldedChildren);
                    var treePids = new List<int>(1 + childTaskProcs.Count + foldedChildren.Count) { rootPid };
                    treePids.AddRange(childTaskProcs.Select(p => p.Pid));
                    treePids.AddRange(foldedChildren.Select(c => c.Process.Pid));

                    var taskAttr = _taskTracker.ResolveActiveTaskForDesktopApp(
                        desktopAppKind,
                        root.DisplayName,
                        root.Process.StartTimeUtc ?? DateTimeOffset.MinValue,
                        childTaskProcs,
                        workspaces,
                        nowUtc,
                        processTreePids: treePids.Distinct().ToList(),
                        allowLiveHandleInspection: isLiveOsScan);

                    if (taskAttr is not null)
                    {
                        if (string.Equals(root.AgentArchetype, ArchetypeApp, StringComparison.Ordinal))
                        {
                            hostAppName = taskAttr.HostAppName;
                            innerTaskAgent = taskAttr.InnerTaskAgent;
                            activeTaskName = taskAttr.ActiveTaskName;
                        }

                        if (!string.IsNullOrWhiteSpace(taskAttr.ProjectPath) &&
                            !ProjectAttributionEngine.IsPoisonedOrNonProjectPath(taskAttr.ProjectPath, workspaces))
                        {
                            workingDir = taskAttr.ProjectPath;
                            attributionSource = taskAttr.AttributionSource;
                        }
                    }
                }
            }

            if (workingDir is not null && ProjectAttributionEngine.IsPoisonedOrNonProjectPath(workingDir, workspaces))
            {
                workingDir = null;
                attributionSource = null;
            }

            ProjectWorkspace? effectiveWorkspace = !string.IsNullOrWhiteSpace(workingDir)
                ? ProjectAttributionEngine.MatchWorkspace(workingDir, workspaces) ?? attribution.MatchedWorkspace ?? root.MatchedWorkspace
                : attribution.MatchedWorkspace ?? root.MatchedWorkspace;
            AgentConfig? effectiveAgent = MatchConfiguredAgent(effectiveWorkspace, effectiveProxy, innerTaskAgent ?? root.DisplayName) ?? root.MatchedAgent;
            bool isGuarded = effectiveProxy is not null || (effectiveWorkspace?.GuardEnabled == true && (effectiveAgent?.GuardAttached ?? false));

            if (effectiveWorkspace is not null &&
                string.IsNullOrWhiteSpace(workingDir) &&
                !ProjectAttributionEngine.IsPoisonedOrNonProjectPath(effectiveWorkspace.Path, workspaces))
            {
                workingDir = ProjectAttributionEngine.CanonicalizeDirectory(effectiveWorkspace.Path);
            }

            // Passive consumer chat desktop apps (e.g. Google Gemini desktop wrapper) are suppressed
            // unless they have an active McpProxy session, spawned MCP/task children, or a resolved workspace.
            if (root.IsPassiveChatOnly &&
                effectiveProxy is null &&
                mcpServers.Count == 0 &&
                string.IsNullOrWhiteSpace(workingDir) &&
                string.IsNullOrWhiteSpace(innerTaskAgent))
            {
                continue;
            }

            // Strict MCP server separation & suppression (Invariant 1 & 2):
            // Never emit standalone MCP server processes or unmatched ActiveProxyRecords as Agentic CLI rows.
            // Fold them into their owning active agent if matched by proxy/shell/folder, otherwise suppress completely.
            if (root.Role == ProcessRole.McpServer || root.IsMcpServerChild)
            {
                TryFoldDetachedMcpServerIntoPrimary(
                    root,
                    lineage,
                    workingDir,
                    mcpServers,
                    childPids,
                    groupedAgents,
                    sessionMetaByKey);
                continue;
            }

            // Generalized Detached Vendor Sibling Folding, Background Worker Suppression & Orphan Helper Suppression
            bool isUnattributedBackgroundCli =
                string.Equals(root.AgentArchetype, ArchetypeCli, StringComparison.Ordinal) &&
                root.SourceType != AgentSourceType.LocalModel &&
                !KnownAiAgents.ContainsKey(root.CleanName) &&
                localPorts.Count == 0 &&
                string.IsNullOrWhiteSpace(workingDir) &&
                string.IsNullOrWhiteSpace(lineage.ShellProcess) &&
                string.IsNullOrWhiteSpace(lineage.TerminalHost) &&
                effectiveProxy is null;

            if (root.Role == ProcessRole.InternalHelper || isUnattributedBackgroundCli)
            {
                bool isVendorRuntimeOrDotHelper =
                    isUnattributedBackgroundCli ||
                    root.IsElectronHelper ||
                    root.IsMcpServerChild ||
                    root.MatchingProxy is not null ||
                    IsInternalHelperBinaryOrLocation(
                        root.CleanName,
                        KernelProcessGraphService.NormalizeProcessName(root.Process.MainModulePath),
                        root.Process.CommandLine,
                        root.Process.MainModulePath);

                if ((isVendorRuntimeOrDotHelper || string.IsNullOrWhiteSpace(workingDir)) &&
                    TryFoldDetachedHelperIntoPrimary(
                        root,
                        workingDir,
                        cloudProviders,
                        remoteEndpoints,
                        localPorts,
                        mcpServers,
                        childPids,
                        mcpChildPids,
                        groupedAgents,
                        sessionMetaByKey))
                {
                    continue;
                }

                // Suppress orphaned internal helpers or un-attributed background CLIs that have no valid workspace.
                if (isUnattributedBackgroundCli || (string.IsNullOrWhiteSpace(workingDir) && effectiveProxy is null))
                {
                    continue;
                }
            }

            // Desktop App Task Deduplication: if a detached headless CLI task worker matches an active Desktop App's
            // (InnerTaskAgent, CanonicalProjectPath) without an external terminal/shell host, merge in place.
            if (root.Role == ProcessRole.PrimaryAgent &&
                string.Equals(root.AgentArchetype, ArchetypeCli, StringComparison.Ordinal) &&
                string.IsNullOrWhiteSpace(lineage.TerminalHost) &&
                string.IsNullOrWhiteSpace(lineage.ShellProcess) &&
                !string.IsNullOrWhiteSpace(workingDir) &&
                TryFoldDetachedInnerTaskWorkerIntoDesktopApp(
                    root,
                    workingDir,
                    cloudProviders,
                    remoteEndpoints,
                    localPorts,
                    mcpServers,
                    childPids,
                    groupedAgents,
                    sessionMetaByKey))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(workingDir))
            {
                workspaceCandidatePaths.Add(workingDir);
            }

            var markers = !string.IsNullOrWhiteSpace(workingDir)
                ? ScanWorkspaceFootprint(workingDir)
                : Array.Empty<string>();

            var runtimeKind = DetermineRuntimeKind(
                cloudProviders,
                localRuntimes,
                localPorts,
                isKnownLocalCli: KnownAiAgents.ContainsKey(root.CleanName) || root.SourceType is AgentSourceType.CLI or AgentSourceType.IDE);

            var primaryCloud = cloudProviders.Count > 0
                ? string.Join(", ", cloudProviders.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                : null;
            var primaryLocal = localRuntimes.Count > 0
                ? string.Join(", ", localRuntimes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                : null;

            var providerOrPort = BuildProviderOrPortLabel(primaryCloud, localRuntimes, localPorts, root.DisplayName);
            int activeToolCount = effectiveAgent?.Permissions.Count ?? 0;
            var attachedMcpList = mcpServers.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();

            string? resolvedProjectPath = !string.IsNullOrWhiteSpace(workingDir) &&
                !ProjectAttributionEngine.IsPoisonedOrNonProjectPath(workingDir, workspaces)
                ? ProjectAttributionEngine.CanonicalizeDirectory(workingDir)
                : null;
            string? resolvedProjectName = !string.IsNullOrWhiteSpace(effectiveWorkspace?.Name)
                ? effectiveWorkspace!.Name
                : !string.IsNullOrWhiteSpace(resolvedProjectPath)
                    ? Path.GetFileName(resolvedProjectPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
                    : null;
            if (string.IsNullOrWhiteSpace(resolvedProjectName) && !string.IsNullOrWhiteSpace(resolvedProjectPath))
            {
                resolvedProjectName = resolvedProjectPath;
            }

            var candidateDto = new DetectedAgentDto(
                Id: root.MatchingProxy is not null && !KnownAiAgents.ContainsKey(root.CleanName)
                    ? $"proxy-{root.MatchingProxy.Id}"
                    : $"detected-{root.Process.Pid}-{root.CleanName}",
                Name: root.DisplayName,
                ProcessName: root.Process.ProcessName,
                Pid: root.Process.Pid,
                RuntimeKind: runtimeKind,
                CloudProvider: primaryCloud,
                LocalRuntime: primaryLocal,
                RemoteEndpoints: [.. remoteEndpoints.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)],
                LocalPorts: [.. localPorts],
                WorkingDirectory: resolvedProjectPath,
                CommandLine: TruncateCommandLine(root.Process.CommandLine),
                IsGuarded: isGuarded,
                GuardedProxyId: effectiveProxy?.Id,
                MatchedWorkspaceId: effectiveWorkspace?.Id,
                MatchedWorkspaceName: effectiveWorkspace?.Name,
                MatchedAgentId: effectiveAgent?.Id ?? effectiveProxy?.AgentId,
                DetectedMarkers: markers,
                DetectedUtc: nowUtc,
                SourceType: root.SourceType,
                ProviderOrPort: providerOrPort,
                ActiveToolCount: activeToolCount,
                AttachedMcpCount: attachedMcpList.Count,
                AttachedMcpServers: attachedMcpList,
                ChildPids: childPids,
                TerminalHost: lineage.TerminalHost,
                ShellProcess: lineage.ShellProcess,
                AttributionSource: attributionSource,
                AgentArchetype: root.AgentArchetype,
                HostAppName: hostAppName,
                InnerTaskAgent: innerTaskAgent,
                ActiveTaskName: activeTaskName,
                ShellPid: lineage.ShellPid,
                ProjectName: resolvedProjectName,
                ProjectPath: resolvedProjectPath,
                McpChildPids: mcpChildPids,
                IsMcpServer: false);

            // Group multi-process sessions by (ShellPid, AgentFamily) first when sharing a terminal shell,
            // then by (AgentIdentity, CanonicalProjectPath) so different project folders/tabs remain distinct rows.
            string normalizedFamily = NormalizeAgentFamily(root.VendorEcosystem, root.DisplayName);
            string? matchedSessionKey = FindMatchingSessionKey(
                groupedAgents,
                sessionMetaByKey,
                normalizedFamily,
                candidateDto,
                root);

            if (matchedSessionKey is not null)
            {
                var (mergedDto, mergedMetaRoot) = MergeSameSessionAgentDto(
                    groupedAgents[matchedSessionKey],
                    sessionMetaByKey[matchedSessionKey].Root,
                    candidateDto,
                    root);
                groupedAgents[matchedSessionKey] = mergedDto;
                sessionMetaByKey[matchedSessionKey] = (mergedMetaRoot, mergedMetaRoot.VendorEcosystem);
            }
            else
            {
                string sessionKey = !string.IsNullOrWhiteSpace(resolvedProjectPath)
                    ? $"{normalizedFamily}|{PolicyEngine.NormalizeWindowsPath(resolvedProjectPath)}"
                    : lineage.ShellPid is > 0
                        ? $"{normalizedFamily}|shell:{lineage.ShellPid.Value}"
                        : $"pid:{rootPid}";

                if (groupedAgents.ContainsKey(sessionKey))
                {
                    sessionKey = $"{sessionKey}|pid:{rootPid}";
                }

                groupedAgents[sessionKey] = candidateDto;
                sessionMetaByKey[sessionKey] = (root, root.VendorEcosystem);
            }
        }

        var detectedAgents = groupedAgents.Values.ToList();

        var registeredNormSet = workspaces
            .Select(w => PolicyEngine.NormalizeWindowsPath(w.Path))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var suggestions = BuildWorkspaceSuggestions(
            workspaceCandidatePaths,
            detectedAgents,
            registeredNormSet);

        var orderedAgents = detectedAgents
            .OrderByDescending(a => a.IsGuarded)
            .ThenBy(a => a.RuntimeKind)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.WorkingDirectory ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.Pid)
            .ToList();

        return new DetectedAgentsSnapshotDto(orderedAgents, suggestions, nowUtc);
    }

    private static bool IsGenericRuntimeCliRoot(AgentClassification root) =>
        !KnownAiAgents.ContainsKey(root.CleanName) &&
        !KnownLocalInferenceRuntimes.ContainsKey(root.CleanName) &&
        !ConditionalAiIdes.Contains(root.CleanName) &&
        KernelProcessGraphService.WrapperAndShimProcesses.Contains(root.CleanName);

    private static string? FindMatchingSessionKey(
        Dictionary<string, DetectedAgentDto> groupedAgents,
        Dictionary<string, (AgentClassification Root, string VendorEcosystem)> sessionMetaByKey,
        string candidateFamily,
        DetectedAgentDto candidate,
        AgentClassification candidateRoot)
    {
        var candidateNormPath = !string.IsNullOrWhiteSpace(candidate.WorkingDirectory)
            ? PolicyEngine.NormalizeWindowsPath(candidate.WorkingDirectory)
            : null;

        foreach (var (key, existing) in groupedAgents)
        {
            if (!sessionMetaByKey.TryGetValue(key, out var meta))
            {
                continue;
            }

            string existingFamily = NormalizeAgentFamily(meta.VendorEcosystem, existing.Name);
            bool compatibleFamily =
                string.Equals(existingFamily, candidateFamily, StringComparison.OrdinalIgnoreCase) ||
                AreCompatibleVendors(meta.VendorEcosystem, candidateRoot.VendorEcosystem, meta.Root);

            bool bothAreDistinctNamedAgents =
                !string.Equals(existing.Name, candidate.Name, StringComparison.OrdinalIgnoreCase) &&
                KnownAiAgents.Values.Any(v => string.Equals(v.DisplayName, existing.Name, StringComparison.OrdinalIgnoreCase)) &&
                KnownAiAgents.Values.Any(v => string.Equals(v.DisplayName, candidate.Name, StringComparison.OrdinalIgnoreCase));

            bool sameShellCompanionRuntime =
                !bothAreDistinctNamedAgents &&
                candidate.ShellPid is > 0 &&
                existing.ShellPid is > 0 &&
                candidate.ShellPid == existing.ShellPid &&
                string.Equals(existing.AgentArchetype, ArchetypeCli, StringComparison.Ordinal) &&
                string.Equals(candidate.AgentArchetype, ArchetypeCli, StringComparison.Ordinal) &&
                (IsGenericRuntimeCliRoot(candidateRoot) || IsGenericRuntimeCliRoot(meta.Root));

            if (!compatibleFamily && !sameShellCompanionRuntime)
            {
                continue;
            }

            // Same shell tab + same agent family (or companion runtime wrapper) -> fold into one unified session row.
            if (candidate.ShellPid is > 0 &&
                existing.ShellPid is > 0 &&
                candidate.ShellPid == existing.ShellPid)
            {
                bool differentFolders =
                    !string.IsNullOrWhiteSpace(candidateNormPath) &&
                    !string.IsNullOrWhiteSpace(existing.WorkingDirectory) &&
                    !string.Equals(
                        PolicyEngine.NormalizeWindowsPath(existing.WorkingDirectory),
                        candidateNormPath,
                        StringComparison.OrdinalIgnoreCase);

                if (!differentFolders)
                {
                    return key;
                }
            }

            // Active proxy session belonging to the same workspace/agent identity enriches the live agent row.
            if (candidateRoot.MatchingProxy is not null &&
                !string.IsNullOrWhiteSpace(existing.MatchedWorkspaceId) &&
                string.Equals(existing.MatchedWorkspaceId, candidateRoot.MatchingProxy.WorkspaceId, StringComparison.OrdinalIgnoreCase))
            {
                return key;
            }

            // Same agent identity + same canonical project path.
            if (!string.IsNullOrWhiteSpace(candidateNormPath) &&
                !string.IsNullOrWhiteSpace(existing.WorkingDirectory) &&
                string.Equals(existing.Name, candidate.Name, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(
                    PolicyEngine.NormalizeWindowsPath(existing.WorkingDirectory),
                    candidateNormPath,
                    StringComparison.OrdinalIgnoreCase))
            {
                return key;
            }
        }

        return null;
    }

    private static string NormalizeAgentFamily(string? vendorEcosystem, string? displayName)
    {
        var combined = $"{vendorEcosystem} {displayName}".ToLowerInvariant();
        if (combined.Contains("antigravity"))
        {
            return "antigravity";
        }
        if (combined.Contains("google") || combined.Contains("gemini"))
        {
            return "gemini";
        }
        if (combined.Contains("claude") || combined.Contains("anthropic"))
        {
            return "anthropic";
        }
        if (combined.Contains("codex") || combined.Contains("chatgpt") || combined.Contains("openai"))
        {
            return "openai";
        }
        if (combined.Contains("cursor"))
        {
            return "cursor";
        }
        if (combined.Contains("windsurf"))
        {
            return "windsurf";
        }
        if (combined.Contains("copilot") || combined.Contains("vs code"))
        {
            return "vscode-copilot";
        }

        return (vendorEcosystem ?? displayName ?? string.Empty).Trim().ToLowerInvariant();
    }

    private static (DetectedAgentDto Merged, AgentClassification PreferredRoot) MergeSameSessionAgentDto(
        DetectedAgentDto firstDto,
        AgentClassification firstRoot,
        DetectedAgentDto secondDto,
        AgentClassification secondRoot)
    {
        static int ScorePrimaryCandidate(DetectedAgentDto dto, AgentClassification root)
        {
            int score = 0;
            if (KnownAiAgents.ContainsKey(root.CleanName)) score += 10;
            if (!IsGenericRuntimeCliRoot(root)) score += 5;
            if (!string.IsNullOrWhiteSpace(dto.ProjectPath)) score += 3;
            if (dto.MatchedWorkspaceId is not null) score += 2;
            return score;
        }

        bool useSecondAsPrimary = ScorePrimaryCandidate(secondDto, secondRoot) > ScorePrimaryCandidate(firstDto, firstRoot);
        var primary = useSecondAsPrimary ? secondDto : firstDto;
        var primaryRoot = useSecondAsPrimary ? secondRoot : firstRoot;
        var secondary = useSecondAsPrimary ? firstDto : secondDto;

        var mergedMcp = new HashSet<string>(primary.AttachedMcpServers ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var s in secondary.AttachedMcpServers ?? []) mergedMcp.Add(s);

        var mergedChildren = new HashSet<int>(primary.ChildPids ?? []);
        mergedChildren.Add(secondary.Pid);
        foreach (var c in secondary.ChildPids ?? []) mergedChildren.Add(c);
        mergedChildren.Remove(primary.Pid);

        var mergedMcpChildren = new HashSet<int>(primary.McpChildPids ?? []);
        foreach (var m in secondary.McpChildPids ?? []) mergedMcpChildren.Add(m);
        mergedMcpChildren.Remove(primary.Pid);

        var mergedPorts = new SortedSet<int>(primary.LocalPorts);
        foreach (var p in secondary.LocalPorts) mergedPorts.Add(p);

        var mergedRemote = new HashSet<string>(primary.RemoteEndpoints, StringComparer.OrdinalIgnoreCase);
        foreach (var r in secondary.RemoteEndpoints) mergedRemote.Add(r);

        var mergedClouds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddSplitValues(primary.CloudProvider, mergedClouds);
        AddSplitValues(secondary.CloudProvider, mergedClouds);

        var mergedLocals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddSplitValues(primary.LocalRuntime, mergedLocals);
        AddSplitValues(secondary.LocalRuntime, mergedLocals);

        var primaryCloud = mergedClouds.Count > 0
            ? string.Join(", ", mergedClouds.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            : null;
        var primaryLocal = mergedLocals.Count > 0
            ? string.Join(", ", mergedLocals.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            : null;

        var mcpList = mergedMcp.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        var runtimeKind = DetermineRuntimeKind(
            mergedClouds,
            mergedLocals,
            mergedPorts,
            isKnownLocalCli: (primary.SourceType is AgentSourceType.CLI or AgentSourceType.IDE) ||
                            (secondary.SourceType is AgentSourceType.CLI or AgentSourceType.IDE));

        var effectiveWorkingDir = primary.WorkingDirectory ?? secondary.WorkingDirectory;
        var effectiveProjectPath = primary.ProjectPath ?? secondary.ProjectPath ?? effectiveWorkingDir;
        var effectiveProjectName = primary.ProjectName ?? secondary.ProjectName;

        var mergedDto = primary with
        {
            RuntimeKind = runtimeKind,
            CloudProvider = primaryCloud,
            LocalRuntime = primaryLocal,
            ProviderOrPort = BuildProviderOrPortLabel(primaryCloud, mergedLocals, mergedPorts, primary.Name),
            WorkingDirectory = effectiveWorkingDir,
            ProjectName = effectiveProjectName,
            ProjectPath = effectiveProjectPath,
            IsGuarded = primary.IsGuarded || secondary.IsGuarded,
            GuardedProxyId = primary.GuardedProxyId ?? secondary.GuardedProxyId,
            MatchedWorkspaceId = primary.MatchedWorkspaceId ?? secondary.MatchedWorkspaceId,
            MatchedWorkspaceName = primary.MatchedWorkspaceName ?? secondary.MatchedWorkspaceName,
            MatchedAgentId = primary.MatchedAgentId ?? secondary.MatchedAgentId,
            ActiveToolCount = Math.Max(primary.ActiveToolCount, secondary.ActiveToolCount),
            LocalPorts = [.. mergedPorts],
            RemoteEndpoints = [.. mergedRemote.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)],
            AttachedMcpCount = mcpList.Count,
            AttachedMcpServers = mcpList,
            ChildPids = [.. mergedChildren.OrderBy(p => p)],
            McpChildPids = [.. mergedMcpChildren.OrderBy(p => p)],
            TerminalHost = primary.TerminalHost ?? secondary.TerminalHost,
            ShellProcess = primary.ShellProcess ?? secondary.ShellProcess,
            AttributionSource = primary.AttributionSource ?? secondary.AttributionSource,
            AgentArchetype = !string.IsNullOrWhiteSpace(primary.AgentArchetype)
                ? primary.AgentArchetype
                : secondary.AgentArchetype,
            HostAppName = primary.HostAppName ?? secondary.HostAppName,
            InnerTaskAgent = primary.InnerTaskAgent ?? secondary.InnerTaskAgent,
            ActiveTaskName = primary.ActiveTaskName ?? secondary.ActiveTaskName,
            ShellPid = primary.ShellPid ?? secondary.ShellPid,
            IsMcpServer = false
        };

        return (mergedDto, primaryRoot);
    }

    private static List<DetectedWorkspaceSuggestionDto> BuildWorkspaceSuggestions(
        HashSet<string> workspaceCandidatePaths,
        List<DetectedAgentDto> detectedAgents,
        HashSet<string> registeredNormSet)
    {
        var suggestions = new List<DetectedWorkspaceSuggestionDto>();

        foreach (var candidatePath in workspaceCandidatePaths.OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            var markers = ScanWorkspaceFootprint(candidatePath);
            var normCandidate = PolicyEngine.NormalizeWindowsPath(candidatePath);
            var linkedAgents = detectedAgents
                .Where(a => !string.IsNullOrWhiteSpace(a.WorkingDirectory) &&
                            string.Equals(PolicyEngine.NormalizeWindowsPath(a.WorkingDirectory), normCandidate, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (markers.Count == 0 && linkedAgents.Count == 0)
            {
                continue;
            }

            var folderName = Path.GetFileName(candidatePath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (string.IsNullOrWhiteSpace(folderName))
            {
                folderName = candidatePath;
            }

            var cloudList = linkedAgents
                .Where(a => !string.IsNullOrWhiteSpace(a.CloudProvider))
                .SelectMany(a => a.CloudProvider!.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var localList = linkedAgents
                .Where(a => !string.IsNullOrWhiteSpace(a.LocalRuntime))
                .SelectMany(a => a.LocalRuntime!.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var suggestedAgentName = linkedAgents.FirstOrDefault()?.Name
                ?? (markers.Any(m => m.Contains("claude", StringComparison.OrdinalIgnoreCase)) ? "Claude Code"
                : markers.Any(m => m.Contains("gemini", StringComparison.OrdinalIgnoreCase)) ? "Antigravity CLI"
                : markers.Any(m => m.Contains("cursor", StringComparison.OrdinalIgnoreCase)) ? "Cursor Agent"
                : string.Empty);

            suggestions.Add(new DetectedWorkspaceSuggestionDto(
                Path: candidatePath,
                SuggestedName: folderName,
                SuggestedAgentName: suggestedAgentName,
                Markers: markers,
                DetectedAgentIds: linkedAgents.Select(a => a.Id).ToList(),
                DetectedCloudProviders: cloudList,
                DetectedLocalRuntimes: localList,
                IsAlreadyRegistered: registeredNormSet.Contains(normCandidate)));
        }

        return suggestions;
    }

    private static Dictionary<int, string> CollectConfirmedInferenceListeningPorts(
        IReadOnlyList<ProcessSample> processes,
        IReadOnlyDictionary<int, IReadOnlyList<TcpConnectionSample>> socketsByPid,
        PeSubsystemReader subsystemReader)
    {
        var result = new Dictionary<int, string>();
        foreach (var proc in processes)
        {
            if (!socketsByPid.TryGetValue(proc.Pid, out var procSockets))
            {
                continue;
            }

            var cleanName = KernelProcessGraphService.NormalizeProcessName(proc.ProcessName);
            var imageName = !string.IsNullOrWhiteSpace(proc.MainModulePath)
                ? KernelProcessGraphService.NormalizeProcessName(proc.MainModulePath)
                : cleanName;

            var subsystem = subsystemReader.Inspect(!string.IsNullOrWhiteSpace(proc.MainModulePath)
                ? proc.MainModulePath
                : proc.CommandLine);

            bool isKnownInferenceBinary =
                KnownLocalInferenceRuntimes.TryGetValue(cleanName, out var inferenceMeta) ||
                KnownLocalInferenceRuntimes.TryGetValue(imageName, out inferenceMeta);

            var (cmdDisplayName, _, _, _, isWrapperInferenceMatch, _, _, _, _) =
                ClassifyCommandLineStrict(proc.CommandLine, proc.MainModulePath, subsystem);

            bool hasNativeAiModules = proc.LoadedAiModules is { Count: > 0 } &&
                                      !IsLikelyNonAiServer(cleanName, imageName, proc.CommandLine);

            foreach (var sock in procSockets)
            {
                if (!TcpTableReader.IsListeningSocket(sock.ToNative()) || sock.LocalPort <= 0)
                {
                    continue;
                }

                if (DedicatedInferencePorts.TryGetValue(sock.LocalPort, out var dedicatedRuntime))
                {
                    result.TryAdd(sock.LocalPort, dedicatedRuntime);
                }
                else if (isKnownInferenceBinary && !string.IsNullOrWhiteSpace(inferenceMeta.DisplayName))
                {
                    result.TryAdd(sock.LocalPort, inferenceMeta.DisplayName);
                }
                else if (isWrapperInferenceMatch && !string.IsNullOrWhiteSpace(cmdDisplayName))
                {
                    result.TryAdd(sock.LocalPort, cmdDisplayName);
                }
                else if (hasNativeAiModules)
                {
                    result.TryAdd(sock.LocalPort, proc.LoadedAiModules![0]);
                }
            }
        }

        return result;
    }

    private static bool HasDirectMcpServerChild(
        int rootPid,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid,
        IReadOnlyDictionary<int, ActiveProxyRecord> proxyByPid,
        out string? directMcpLabel)
    {
        directMcpLabel = null;
        if (!childrenByPid.TryGetValue(rootPid, out var kids))
        {
            return false;
        }

        foreach (int kidPid in kids)
        {
            if (proxyByPid.ContainsKey(kidPid))
            {
                directMcpLabel = "aegisx-mcpproxy";
                return true;
            }

            if (!processByPid.TryGetValue(kidPid, out var kidProc))
            {
                continue;
            }

            var kidClean = KernelProcessGraphService.NormalizeProcessName(kidProc.ProcessName);
            if (string.Equals(kidClean, "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase))
            {
                directMcpLabel = ExtractMcpServerLabel(kidProc.CommandLine, kidProc.MainModulePath) ?? "aegisx-mcpproxy";
                return true;
            }

            if (IsMcpServerInvocation(kidProc.CommandLine, kidProc.MainModulePath))
            {
                directMcpLabel = ExtractMcpServerLabel(kidProc.CommandLine, kidProc.MainModulePath) ?? "mcp-stdio";
                return true;
            }
        }

        return false;
    }

    private static AgentClassification ClassifySingleProcess(
        ProcessSample proc,
        IReadOnlyList<TcpConnectionSample>? procSockets,
        ActiveProxyRecord? matchingProxy,
        IReadOnlyList<ProjectWorkspace> workspaces,
        IReadOnlyDictionary<IPAddress, string> resolvedRemoteHosts,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid,
        IReadOnlyDictionary<int, ActiveProxyRecord> proxyByPid,
        IReadOnlyDictionary<int, string> activeLocalInferencePorts,
        PeSubsystemReader subsystemReader)
    {
        var cleanName = KernelProcessGraphService.NormalizeProcessName(proc.ProcessName);
        var imageName = !string.IsNullOrWhiteSpace(proc.MainModulePath)
            ? KernelProcessGraphService.NormalizeProcessName(proc.MainModulePath)
            : cleanName;

        // Rule 1: Never report browsers or Windows OS system processes.
        if (KernelProcessGraphService.BrowserProcesses.Contains(cleanName) ||
            KernelProcessGraphService.BrowserProcesses.Contains(imageName) ||
            KernelProcessGraphService.ExcludedSystemProcesses.Contains(cleanName) ||
            KernelProcessGraphService.ExcludedSystemProcesses.Contains(imageName))
        {
            return EmptyClassification(proc, cleanName, isNonAiServer: false);
        }

        var subsystem = subsystemReader.Inspect(!string.IsNullOrWhiteSpace(proc.MainModulePath)
            ? proc.MainModulePath
            : proc.CommandLine);

        bool isKnownAiBinary = KnownAiAgents.TryGetValue(cleanName, out var aiMeta) ||
                               KnownAiAgents.TryGetValue(imageName, out aiMeta);

        bool isKnownInferenceBinary = KnownLocalInferenceRuntimes.TryGetValue(cleanName, out var inferenceMeta) ||
                                      KnownLocalInferenceRuntimes.TryGetValue(imageName, out inferenceMeta);

        bool isConditionalIde = ConditionalAiIdes.Contains(cleanName) ||
                                ConditionalAiIdes.Contains(imageName);

        bool hasShellAncestor = HasShellAncestor(proc.Pid, processByPid, parentByPid);

        var (cmdDisplayName, cmdSourceType, cmdCloudProvider, isWrapperAiMatch, isWrapperInferenceMatch, isMcpChild, mcpLabel, cmdArchetype, isCmdInternalHelper) =
            ClassifyCommandLineStrict(proc.CommandLine, proc.MainModulePath, subsystem, hasShellAncestor);

        // Rule: Never classify a process as "Gemini CLI" inside an Antigravity (agy / Antigravity.exe) lineage,
        // or from .gemini config paths / GEMINI_API_KEY env vars.
        bool inAntigravityLineage = HasAntigravityLineage(proc.Pid, proc, processByPid, parentByPid, childrenByPid);
        if (inAntigravityLineage &&
            (string.Equals(cmdDisplayName, "Gemini CLI", StringComparison.Ordinal) ||
             string.Equals(cleanName, "gemini", StringComparison.OrdinalIgnoreCase)))
        {
            if (string.Equals(cmdDisplayName, "Gemini CLI", StringComparison.Ordinal))
            {
                cmdDisplayName = null;
                cmdSourceType = null;
                cmdCloudProvider = null;
                isWrapperAiMatch = false;
                cmdArchetype = null;
            }
            if (string.Equals(cleanName, "gemini", StringComparison.OrdinalIgnoreCase))
            {
                isKnownAiBinary = false;
                aiMeta = default;
            }
        }

        if (IsEmbeddedIdeCopilotWorker(proc.CommandLine, proc.MainModulePath) ||
            (string.Equals(cleanName, "copilot", StringComparison.OrdinalIgnoreCase) &&
             !hasShellAncestor &&
             HasAncestorProcessNamed(proc.Pid, "devenv", processByPid, parentByPid)))
        {
            var vsCombined = $"{proc.MainModulePath} {proc.CommandLine}";
            if (vsCombined.Contains(@"\Microsoft Visual Studio\", StringComparison.OrdinalIgnoreCase) ||
                vsCombined.Contains("/Microsoft Visual Studio/", StringComparison.OrdinalIgnoreCase) ||
                vsCombined.Contains("VSGitHubCopilotLogs", StringComparison.OrdinalIgnoreCase) ||
                vsCombined.Contains("COPILOT_SDK_AUTH_TOKEN", StringComparison.OrdinalIgnoreCase) ||
                HasAncestorProcessNamed(proc.Pid, "devenv", processByPid, parentByPid) ||
                (!hasShellAncestor &&
                 vsCombined.Contains("--headless", StringComparison.OrdinalIgnoreCase) &&
                 vsCombined.Contains("--stdio", StringComparison.OrdinalIgnoreCase)))
            {
                return EmptyClassification(proc, cleanName, isNonAiServer: false);
            }

            if (string.Equals(cleanName, "copilot", StringComparison.OrdinalIgnoreCase))
            {
                isKnownAiBinary = false;
                aiMeta = default;
            }
        }

        bool looksLikeNonAiServer = IsLikelyNonAiServer(cleanName, imageName, proc.CommandLine);
        bool isBehavioralExcludedTool =
            ExcludedBehavioralCliTools.Contains(cleanName) ||
            ExcludedBehavioralCliTools.Contains(imageName);
        bool allowBehavioralCliSignals =
            hasShellAncestor &&
            subsystem != PeSubsystemKind.WindowsGui &&
            !isConditionalIde &&
            !looksLikeNonAiServer &&
            !isBehavioralExcludedTool;

        var localPorts = new SortedSet<int>();
        var localRuntimes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cloudProviders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var remoteEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool hasAnyListeningPort = false;
        bool hasLocalInferenceClientSocket = false;

        if (procSockets is not null)
        {
            foreach (var sock in procSockets)
            {
                var nativeSock = sock.ToNative();
                if (TcpTableReader.IsListeningSocket(nativeSock))
                {
                    hasAnyListeningPort = true;
                    if (DedicatedInferencePorts.TryGetValue(sock.LocalPort, out var dedicatedRuntime))
                    {
                        localPorts.Add(sock.LocalPort);
                        localRuntimes.Add(dedicatedRuntime);
                    }
                    else if ((isKnownInferenceBinary || isWrapperInferenceMatch || (proc.LoadedAiModules?.Count > 0)) &&
                             ConditionalInferencePorts.TryGetValue(sock.LocalPort, out var condRuntime))
                    {
                        localPorts.Add(sock.LocalPort);
                        localRuntimes.Add(condRuntime);
                    }
                    else if (isKnownInferenceBinary && sock.LocalPort > 0)
                    {
                        localPorts.Add(sock.LocalPort);
                        localRuntimes.Add(inferenceMeta.DisplayName!);
                    }
                    else if (proc.LoadedAiModules is { Count: > 0 } && sock.LocalPort > 0)
                    {
                        localPorts.Add(sock.LocalPort);
                        localRuntimes.Add(proc.LoadedAiModules[0]);
                    }
                }
                else if (sock.State == TcpTableReader.TcpStateEstablished ||
                         sock.State == TcpTableReader.TcpStateSynSent)
                {
                    if (!IPAddress.IsLoopback(sock.RemoteAddress) &&
                        !sock.RemoteAddress.Equals(IPAddress.Any) &&
                        !sock.RemoteAddress.Equals(IPAddress.IPv6Any))
                    {
                        if (!isBehavioralExcludedTool &&
                            resolvedRemoteHosts.TryGetValue(sock.RemoteAddress, out var hostName) &&
                            ClassifyCloudProviderHost(hostName) is { } provider)
                        {
                            cloudProviders.Add(provider);
                            remoteEndpoints.Add($"{hostName}:{sock.RemotePort}");
                        }
                    }
                    else if (allowBehavioralCliSignals &&
                             IPAddress.IsLoopback(sock.RemoteAddress) &&
                             sock.RemotePort > 0 &&
                             activeLocalInferencePorts.TryGetValue(sock.RemotePort, out var targetInferenceRuntime))
                    {
                        hasLocalInferenceClientSocket = true;
                        localRuntimes.Add(targetInferenceRuntime);
                    }
                }
            }
        }

        // Rule 2: Silent NonAiServer filtering for ordinary web servers, APIs, and databases.
        bool hasNativeAiModules = proc.LoadedAiModules is { Count: > 0 } && !looksLikeNonAiServer;

        if ((looksLikeNonAiServer || (hasAnyListeningPort && localPorts.Count == 0 && !hasNativeAiModules)) &&
            !isKnownAiBinary &&
            !isKnownInferenceBinary &&
            !isWrapperAiMatch &&
            !isWrapperInferenceMatch &&
            !isMcpChild &&
            !hasNativeAiModules &&
            !hasLocalInferenceClientSocket &&
            cloudProviders.Count == 0 &&
            matchingProxy is null)
        {
            return EmptyClassification(proc, cleanName, isNonAiServer: true);
        }

        bool isTransientCmdShim =
            (string.Equals(cleanName, "cmd", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(imageName, "cmd", StringComparison.OrdinalIgnoreCase)) &&
            !string.IsNullOrWhiteSpace(proc.CommandLine) &&
            (proc.CommandLine.Contains("/c ", StringComparison.OrdinalIgnoreCase) ||
             proc.CommandLine.EndsWith(" /c", StringComparison.OrdinalIgnoreCase));

        bool isWrapperOrShell =
            isTransientCmdShim ||
            (!ShellWrapperExecutables.Contains(cleanName) &&
             !ShellWrapperExecutables.Contains(imageName) &&
             !string.Equals(cleanName, "windowsterminal", StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(cleanName, "wt", StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(cleanName, "openconsole", StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(cleanName, "conhost", StringComparison.OrdinalIgnoreCase) &&
             (KernelProcessGraphService.WrapperAndShimProcesses.Contains(cleanName) ||
              KernelProcessGraphService.WrapperAndShimProcesses.Contains(imageName)));

        // Rule 3: Positive verification only (no generic fallback AI labels; NEVER promote MCP wrappers to Agentic CLI).
        if (isKnownAiBinary && !string.IsNullOrWhiteSpace(aiMeta.DisplayName))
        {
            localRuntimes.Add(aiMeta.DisplayName);
            if (!string.IsNullOrWhiteSpace(aiMeta.DefaultCloudProvider) && cloudProviders.Count == 0)
            {
                cloudProviders.Add(aiMeta.DefaultCloudProvider);
            }
        }
        else if (isKnownInferenceBinary)
        {
            localRuntimes.Add(inferenceMeta.DisplayName);
        }
        else if (isWrapperInferenceMatch && cmdDisplayName is not null)
        {
            localRuntimes.Add(cmdDisplayName);
        }
        else if (hasNativeAiModules)
        {
            foreach (var modRuntime in proc.LoadedAiModules!)
            {
                localRuntimes.Add(modRuntime);
            }
        }
        else if (isWrapperAiMatch && !string.IsNullOrWhiteSpace(cmdCloudProvider) && cloudProviders.Count == 0)
        {
            cloudProviders.Add(cmdCloudProvider);
        }

        bool hasCloudSocket = cloudProviders.Count > 0 && (!isBehavioralExcludedTool || isKnownAiBinary || isWrapperAiMatch);
        bool hasPrimaryAiIdentity =
            isKnownAiBinary ||
            isKnownInferenceBinary ||
            localPorts.Count > 0 ||
            isWrapperAiMatch ||
            isWrapperInferenceMatch ||
            hasNativeAiModules ||
            hasCloudSocket ||
            hasLocalInferenceClientSocket;

        string? directMcpChildLabel = null;
        bool isMcpWrapperOnly =
            !isMcpChild &&
            matchingProxy is null &&
            !hasPrimaryAiIdentity &&
            !isConditionalIde &&
            !isCmdInternalHelper &&
            isWrapperOrShell &&
            HasDirectMcpServerChild(proc.Pid, processByPid, childrenByPid, proxyByPid, out directMcpChildLabel);

        bool isRecognizedInternalHelper =
            isCmdInternalHelper &&
            !string.IsNullOrWhiteSpace(cmdCloudProvider) &&
            (HasInternalHelperBinaryPattern(cleanName, imageName) ||
             PathContainsHiddenDotDirectory(proc.MainModulePath) ||
             PathContainsHiddenDotDirectory(proc.CommandLine));

        bool isAiCandidate =
            matchingProxy is not null ||
            isMcpChild ||
            isMcpWrapperOnly ||
            hasPrimaryAiIdentity ||
            isRecognizedInternalHelper;

        if (!isAiCandidate)
        {
            return EmptyClassification(proc, cleanName, isNonAiServer: false);
        }

        string? workingDir = ProjectAttributionEngine.ExtractFolderFromCommandLine(
            proc.CommandLine,
            proc.PebWorkingDirectory,
            workspaces,
            allowPositionalFolder: !(isMcpChild || isMcpWrapperOnly));
        if (string.IsNullOrWhiteSpace(workingDir) &&
            !string.IsNullOrWhiteSpace(proc.PebWorkingDirectory) &&
            ProjectAttributionEngine.IsUsefulWorkspacePath(proc.PebWorkingDirectory))
        {
            workingDir = proc.PebWorkingDirectory;
        }

        bool isElectronHelper = IsElectronHelperCommandLine(proc.CommandLine);
        bool isMcpServer =
            isMcpChild ||
            isMcpWrapperOnly ||
            (matchingProxy is not null && !hasPrimaryAiIdentity && !isKnownAiBinary && !isKnownInferenceBinary && !isConditionalIde) ||
            string.Equals(cleanName, "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase);

        var (displayName, sourceType, agentArchetype, isPassiveChatOnly) = ResolveIdentityAndArchetype(
            proc,
            cleanName,
            imageName,
            subsystem,
            isKnownAiBinary,
            aiMeta,
            isKnownInferenceBinary,
            inferenceMeta,
            isConditionalIde,
            isElectronHelper,
            cmdDisplayName,
            cmdSourceType,
            cmdArchetype,
            isWrapperInferenceMatch,
            hasNativeAiModules,
            localPorts.Count > 0,
            localRuntimes,
            cloudProviders,
            processByPid,
            parentByPid,
            childrenByPid);

        if (isKnownAiBinary && string.Equals(agentArchetype, ArchetypeApp, StringComparison.Ordinal))
        {
            localRuntimes.Add(displayName);
        }

        string vendorEcosystem = InferVendorEcosystem(
            cleanName,
            imageName,
            proc.CommandLine,
            proc.MainModulePath,
            cloudProviders,
            displayName);

        bool isVerifiedTerminalCli =
            hasShellAncestor &&
            subsystem != PeSubsystemKind.WindowsGui &&
            !isElectronHelper &&
            !isMcpServer &&
            !HasInternalHelperBinaryPattern(cleanName, imageName) &&
            (isKnownAiBinary ||
             isWrapperAiMatch ||
             hasCloudSocket ||
             hasLocalInferenceClientSocket ||
             HasExplicitCliPackageEntrypoint(proc.CommandLine) ||
             IsVerifiedUserCliInstallPath(proc.MainModulePath ?? proc.CommandLine));

        bool isInternalHelper =
            isElectronHelper ||
            isMcpServer ||
            HasInternalHelperBinaryPattern(cleanName, imageName) ||
            (PathContainsHiddenDotDirectory(proc.MainModulePath) && !IsVerifiedUserCliInstallPath(proc.MainModulePath)) ||
            (!isVerifiedTerminalCli &&
             (isCmdInternalHelper || IsInternalHelperBinaryOrLocation(cleanName, imageName, proc.CommandLine, proc.MainModulePath)));

        // Enforce strict separation: MCP servers & wrappers around MCP servers ALWAYS get
        // ProcessRole.McpServer and ArchetypeMcpServer ("MCP Server"), never Agentic CLI.
        if (isMcpServer)
        {
            agentArchetype = ArchetypeMcpServer;
            isPassiveChatOnly = false;
            if (isMcpWrapperOnly && !string.IsNullOrWhiteSpace(directMcpChildLabel))
            {
                displayName = directMcpChildLabel;
            }
        }

        var processRole = isMcpServer
            ? ProcessRole.McpServer
            : isInternalHelper
                ? ProcessRole.InternalHelper
                : ProcessRole.PrimaryAgent;

        var matchedWorkspace = matchingProxy is not null
            ? workspaces.FirstOrDefault(w => string.Equals(w.Id, matchingProxy.WorkspaceId, StringComparison.OrdinalIgnoreCase))
            : ProjectAttributionEngine.MatchWorkspace(workingDir, workspaces);
        var matchedAgent = MatchConfiguredAgent(matchedWorkspace, matchingProxy, displayName);
        bool isGuarded = matchingProxy is not null || (matchedAgent?.Connected == true && matchedWorkspace?.GuardEnabled == true);

        if (matchedWorkspace is not null && string.IsNullOrWhiteSpace(workingDir))
        {
            workingDir = matchedWorkspace.Path;
        }

        var runtimeKind = DetermineRuntimeKind(
            cloudProviders,
            localRuntimes,
            localPorts,
            isKnownLocalCli: isKnownAiBinary || isWrapperAiMatch || isMcpChild || sourceType is AgentSourceType.CLI or AgentSourceType.IDE);

        var primaryCloud = cloudProviders.Count > 0
            ? string.Join(", ", cloudProviders.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            : null;
        var primaryLocal = localRuntimes.Count > 0
            ? string.Join(", ", localRuntimes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            : null;

        return new AgentClassification(
            Process: proc,
            CleanName: cleanName,
            DisplayName: displayName,
            SourceType: sourceType,
            AgentArchetype: agentArchetype,
            Role: processRole,
            VendorEcosystem: vendorEcosystem,
            RuntimeKind: runtimeKind,
            CloudProvider: primaryCloud,
            LocalRuntime: primaryLocal,
            ProviderOrPort: BuildProviderOrPortLabel(primaryCloud, localRuntimes, localPorts, isKnownAiBinary || isKnownInferenceBinary || hasNativeAiModules ? displayName : cmdDisplayName),
            LocalPorts: localPorts,
            RemoteEndpoints: remoteEndpoints,
            WorkingDirectory: workingDir,
            IsElectronHelper: isElectronHelper,
            IsMcpServerChild: isMcpServer,
            McpServerLabel: mcpLabel ?? directMcpChildLabel ?? (matchingProxy is not null ? (matchedAgent?.Name ?? "aegisx-mcpproxy") : null),
            MatchingProxy: matchingProxy,
            MatchedWorkspace: matchedWorkspace,
            MatchedAgent: matchedAgent,
            IsGuarded: isGuarded,
            IsNonAiServer: false,
            IsAiCandidate: true,
            IsPassiveChatOnly: isPassiveChatOnly);
    }

    private static AgentClassification EmptyClassification(ProcessSample proc, string cleanName, bool isNonAiServer) =>
        new(
            Process: proc,
            CleanName: cleanName,
            DisplayName: proc.ProcessName,
            SourceType: AgentSourceType.CLI,
            AgentArchetype: ArchetypeCli,
            Role: ProcessRole.PrimaryAgent,
            VendorEcosystem: cleanName,
            RuntimeKind: AgentRuntimeKind.Local,
            CloudProvider: null,
            LocalRuntime: null,
            ProviderOrPort: string.Empty,
            LocalPorts: new SortedSet<int>(),
            RemoteEndpoints: new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            WorkingDirectory: null,
            IsElectronHelper: false,
            IsMcpServerChild: false,
            McpServerLabel: null,
            MatchingProxy: null,
            MatchedWorkspace: null,
            MatchedAgent: null,
            IsGuarded: false,
            IsNonAiServer: isNonAiServer,
            IsAiCandidate: false);

    private static bool IsElectronHelperCommandLine(string? commandLine) =>
        !string.IsNullOrWhiteSpace(commandLine) &&
        (commandLine.Contains("--type=renderer", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--type=gpu-process", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--type=utility", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--type=zygote", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--type=crashpad-handler", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--type=extensionhost", StringComparison.OrdinalIgnoreCase));

    private static bool HasShellAncestor(
        int pid,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid)
    {
        int current = pid;
        var visited = new HashSet<int> { pid };
        for (int depth = 0; depth < 12; depth++)
        {
            if (!parentByPid.TryGetValue(current, out int parentPid) || !visited.Add(parentPid))
            {
                break;
            }

            if (processByPid.TryGetValue(parentPid, out var parentProc))
            {
                var parentName = KernelProcessGraphService.NormalizeProcessName(parentProc.ProcessName);
                if (ShellWrapperExecutables.Contains(parentName))
                {
                    return true;
                }
            }

            current = parentPid;
        }

        return false;
    }

    private static List<ProcessSample> CollectNonHelperDescendants(
        int rootPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        List<AgentClassification> foldedChildren)
    {
        var result = new List<ProcessSample>();
        var seen = new HashSet<int> { rootPid };

        foreach (var child in foldedChildren)
        {
            if (!child.IsElectronHelper && seen.Add(child.Process.Pid))
            {
                result.Add(child.Process);
            }
        }

        var queue = new Queue<(int Pid, int Depth)>();
        queue.Enqueue((rootPid, 0));

        while (queue.Count > 0)
        {
            var (currentPid, depth) = queue.Dequeue();
            if (depth >= 4 || !childrenByPid.TryGetValue(currentPid, out var kids))
            {
                continue;
            }

            foreach (var kidPid in kids)
            {
                if (!processByPid.TryGetValue(kidPid, out var kidProc))
                {
                    continue;
                }

                if (!IsElectronHelperCommandLine(kidProc.CommandLine) && seen.Add(kidPid))
                {
                    result.Add(kidProc);
                }

                queue.Enqueue((kidPid, depth + 1));
            }
        }

        return result;
    }

    private static bool HasAntigravityLineage(
        int pid,
        ProcessSample proc,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid)
    {
        static bool IsAntigravityProc(ProcessSample p)
        {
            var cn = KernelProcessGraphService.NormalizeProcessName(p.ProcessName);
            var im = !string.IsNullOrWhiteSpace(p.MainModulePath)
                ? KernelProcessGraphService.NormalizeProcessName(p.MainModulePath)
                : cn;

            return string.Equals(cn, "antigravity", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cn, "antigravityide", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cn, "agy", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(im, "antigravity", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(im, "antigravityide", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(im, "agy", StringComparison.OrdinalIgnoreCase) ||
                   (!string.IsNullOrWhiteSpace(p.MainModulePath) &&
                    p.MainModulePath.Contains("antigravity", StringComparison.OrdinalIgnoreCase)) ||
                   (!string.IsNullOrWhiteSpace(p.CommandLine) &&
                    p.CommandLine.Contains("antigravity", StringComparison.OrdinalIgnoreCase));
        }

        if (IsAntigravityProc(proc))
        {
            return true;
        }

        // Check ancestors up the process tree.
        int current = pid;
        var visited = new HashSet<int> { pid };
        for (int depth = 0; depth < 12; depth++)
        {
            if (!parentByPid.TryGetValue(current, out int parentPid) || !visited.Add(parentPid))
            {
                break;
            }

            if (processByPid.TryGetValue(parentPid, out var parentProc))
            {
                var pClean = KernelProcessGraphService.NormalizeProcessName(parentProc.ProcessName);
                // Do not leak Antigravity GUI lineage across an interactive user terminal shell into standalone CLI runs.
                if (ShellWrapperExecutables.Contains(pClean))
                {
                    break;
                }

                if (IsAntigravityProc(parentProc))
                {
                    return true;
                }
            }

            current = parentPid;
        }

        // Check descendants (up to 3 levels deep).
        var queue = new Queue<(int Pid, int Depth)>();
        queue.Enqueue((pid, 0));
        while (queue.Count > 0)
        {
            var (curPid, depth) = queue.Dequeue();
            if (depth >= 3 || !childrenByPid.TryGetValue(curPid, out var kids))
            {
                continue;
            }

            foreach (var kidPid in kids)
            {
                if (!visited.Add(kidPid) || !processByPid.TryGetValue(kidPid, out var kidProc))
                {
                    continue;
                }

                if (IsAntigravityProc(kidProc))
                {
                    return true;
                }

                queue.Enqueue((kidPid, depth + 1));
            }
        }

        return false;
    }

    private static bool IsDesktopElectronApp(
        ProcessSample proc,
        string binaryKind,
        PeSubsystemKind subsystem,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid)
    {
        var cmd = proc.CommandLine ?? string.Empty;
        var path = proc.MainModulePath ?? string.Empty;

        // Strong CLI / package indicators always keep CLI tools as Agentic CLI.
        var normalizedCmdPath = cmd.Replace('\\', '/');
        bool hasStrongCliMarkers = binaryKind == "claude"
            ? normalizedCmdPath.Contains("@anthropic-ai/claude-code", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("claude-code", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("claude.js", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("claude.cmd", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--print", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--dangerously-skip-permissions", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--mcp-config", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--output-format", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--resume", StringComparison.OrdinalIgnoreCase)
            : normalizedCmdPath.Contains("@openai/codex", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("codex.js", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("codex.cmd", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--full-auto", StringComparison.OrdinalIgnoreCase) ||
              cmd.Contains("--approval-mode", StringComparison.OrdinalIgnoreCase);

        if (hasStrongCliMarkers ||
            path.Contains(@"\.local\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\npm\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\bun\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\scoop\", StringComparison.OrdinalIgnoreCase) ||
            subsystem == PeSubsystemKind.WindowsCui ||
            HasShellAncestor(proc.Pid, processByPid, parentByPid))
        {
            return false;
        }

        if (subsystem == PeSubsystemKind.WindowsGui ||
            PeSubsystemReader.IsKnownGuiDesktopInstallPath(path))
        {
            return true;
        }

        bool hasDesktopPath = binaryKind == "claude"
            ? path.Contains(@"\AnthropicClaude\", StringComparison.OrdinalIgnoreCase) ||
              path.Contains(@"\WindowsApps\Claude", StringComparison.OrdinalIgnoreCase) ||
              path.Contains(@"\Programs\Claude\Claude.exe", StringComparison.OrdinalIgnoreCase) ||
              path.Contains(@"\Claude\Claude.exe", StringComparison.OrdinalIgnoreCase)
            : path.Contains(@"\OpenAI\", StringComparison.OrdinalIgnoreCase) ||
              path.Contains(@"\WindowsApps\OpenAI.Codex", StringComparison.OrdinalIgnoreCase) ||
              path.Contains(@"\Programs\Codex\Codex.exe", StringComparison.OrdinalIgnoreCase) ||
              path.Contains(@"\Codex\Codex.exe", StringComparison.OrdinalIgnoreCase);

        bool hasElectronCmd =
            IsElectronHelperCommandLine(cmd) ||
            cmd.Contains("--user-data-dir", StringComparison.OrdinalIgnoreCase) ||
            cmd.Contains("--squirrel-", StringComparison.OrdinalIgnoreCase) ||
            cmd.Contains("--enable-features", StringComparison.OrdinalIgnoreCase);

        bool hasElectronChild = childrenByPid.TryGetValue(proc.Pid, out var childPids) &&
            childPids.Any(cPid => processByPid.TryGetValue(cPid, out var childProc) &&
                                   IsElectronHelperCommandLine(childProc.CommandLine));

        return hasDesktopPath || hasElectronCmd || hasElectronChild;
    }

    private static bool IsAntigravityIdeProcess(ProcessSample proc)
    {
        var path = proc.MainModulePath ?? string.Empty;
        var cmd = proc.CommandLine ?? string.Empty;
        var title = proc.WindowTitle ?? string.Empty;

        if (path.Contains(@"\AntigravityIDE\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Antigravity IDE\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (title.Contains("Antigravity IDE", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!IsElectronHelperCommandLine(cmd) &&
            (cmd.Contains("--ide", StringComparison.OrdinalIgnoreCase) ||
             cmd.Contains("--antigravity-ide", StringComparison.OrdinalIgnoreCase) ||
             cmd.Contains("--folder-uri", StringComparison.OrdinalIgnoreCase) ||
             cmd.Contains("--workspace-folder", StringComparison.OrdinalIgnoreCase) ||
             ContainsWordToken(cmd, "--workspace") ||
             ContainsWordToken(cmd, "--diff") ||
             ContainsWordToken(cmd, "--goto") ||
             ContainsWordToken(cmd, "--new-window")))
        {
            return true;
        }

        return false;
    }

    private static (string DisplayName, AgentSourceType SourceType, string Archetype, bool IsPassiveChatOnly) ResolveIdentityAndArchetype(
        ProcessSample proc,
        string cleanName,
        string imageName,
        PeSubsystemKind subsystem,
        bool isKnownAiBinary,
        (string DisplayName, string? DefaultCloudProvider, AgentSourceType SourceType, string Archetype) aiMeta,
        bool isKnownInferenceBinary,
        (string DisplayName, int? DefaultPort, string Archetype) inferenceMeta,
        bool isConditionalIde,
        bool isElectronHelper,
        string? cmdDisplayName,
        AgentSourceType? cmdSourceType,
        string? cmdArchetype,
        bool isWrapperInferenceMatch,
        bool hasNativeAiModules,
        bool hasInferencePorts,
        HashSet<string> localRuntimes,
        HashSet<string> cloudProviders,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid)
    {
        if (isConditionalIde)
        {
            if (JetBrainsDisplayNames.TryGetValue(cleanName, out var jbName) ||
                JetBrainsDisplayNames.TryGetValue(imageName, out jbName))
            {
                return (jbName, AgentSourceType.IDE, ArchetypeIde, false);
            }

            string ideName = cleanName.Contains("zed", StringComparison.OrdinalIgnoreCase)
                ? "Zed AI"
                : "VS Code Agent";
            return (ideName, AgentSourceType.IDE, ArchetypeIde, false);
        }

        var modulePath = proc.MainModulePath ?? string.Empty;

        if (isKnownAiBinary)
        {
            if (string.Equals(cleanName, "claude", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(imageName, "claude", StringComparison.OrdinalIgnoreCase))
            {
                if (IsDesktopElectronApp(proc, "claude", subsystem, processByPid, parentByPid, childrenByPid))
                {
                    return ("Claude Desktop", AgentSourceType.CloudAgent, ArchetypeApp, false);
                }

                return ("Claude Code", AgentSourceType.CLI, ArchetypeCli, false);
            }

            if (string.Equals(cleanName, "codex", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(imageName, "codex", StringComparison.OrdinalIgnoreCase))
            {
                if (IsDesktopElectronApp(proc, "codex", subsystem, processByPid, parentByPid, childrenByPid))
                {
                    return ("Codex Desktop", AgentSourceType.CloudAgent, ArchetypeApp, false);
                }

                return ("Codex CLI", AgentSourceType.CLI, ArchetypeCli, false);
            }

            if (string.Equals(cleanName, "antigravity", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(imageName, "antigravity", StringComparison.OrdinalIgnoreCase))
            {
                if (subsystem != PeSubsystemKind.WindowsGui &&
                    !isElectronHelper &&
                    !string.IsNullOrWhiteSpace(proc.CommandLine) &&
                    (proc.CommandLine.Contains("@antigravity/cli", StringComparison.OrdinalIgnoreCase) ||
                     proc.CommandLine.Contains("antigravity-cli", StringComparison.OrdinalIgnoreCase) ||
                     ContainsWordToken(proc.CommandLine, "agy")))
                {
                    return ("Antigravity CLI", AgentSourceType.CLI, ArchetypeCli, false);
                }

                return IsAntigravityIdeProcess(proc)
                    ? ("Antigravity IDE", AgentSourceType.IDE, ArchetypeIde, false)
                    : ("Antigravity", AgentSourceType.CloudAgent, ArchetypeApp, false);
            }

            if (string.Equals(cleanName, "gemini", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(imageName, "gemini", StringComparison.OrdinalIgnoreCase))
            {
                if (subsystem == PeSubsystemKind.WindowsGui ||
                    modulePath.Contains(@"\Google\Gemini\", StringComparison.OrdinalIgnoreCase) ||
                    PeSubsystemReader.IsKnownGuiDesktopInstallPath(modulePath))
                {
                    return ("Gemini Desktop", AgentSourceType.CloudAgent, ArchetypeApp, true);
                }

                return ("Gemini CLI", AgentSourceType.CLI, ArchetypeCli, false);
            }

            // General PE Subsystem gate: a WindowsGui binary can NEVER be emitted as Agentic CLI.
            if (subsystem == PeSubsystemKind.WindowsGui &&
                string.Equals(aiMeta.Archetype, ArchetypeCli, StringComparison.Ordinal))
            {
                return ($"{proc.ProcessName} Desktop", AgentSourceType.CloudAgent, ArchetypeApp, true);
            }

            return (aiMeta.DisplayName, aiMeta.SourceType, aiMeta.Archetype, false);
        }

        if (isKnownInferenceBinary)
        {
            return (inferenceMeta.DisplayName, AgentSourceType.LocalModel, inferenceMeta.Archetype, false);
        }

        if (subsystem == PeSubsystemKind.WindowsGui &&
            string.Equals(cmdArchetype, ArchetypeCli, StringComparison.Ordinal))
        {
            bool isPassiveConsumerChat =
                modulePath.Contains(@"\Google\Gemini\", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(cleanName, "gemini", StringComparison.OrdinalIgnoreCase);
            return ($"{proc.ProcessName} Desktop", AgentSourceType.CloudAgent, ArchetypeApp, isPassiveConsumerChat);
        }

        var displayName = cmdDisplayName
            ?? (localRuntimes.Count > 0 && cloudProviders.Count == 0
                ? localRuntimes.First()
                : cloudProviders.Count > 0
                    ? $"{proc.ProcessName} ({string.Join(", ", cloudProviders.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))})"
                    : $"{proc.ProcessName} CLI");

        var sourceType = isWrapperInferenceMatch || hasInferencePorts || hasNativeAiModules
            ? AgentSourceType.LocalModel
            : cmdSourceType ?? (cloudProviders.Count > 0 ? AgentSourceType.CloudAgent : AgentSourceType.CLI);

        var archetype = !string.IsNullOrWhiteSpace(cmdArchetype)
            ? cmdArchetype
            : sourceType == AgentSourceType.IDE
                ? ArchetypeIde
                : ArchetypeCli;

        return (displayName, sourceType, archetype, false);
    }

    private static void PromoteConditionalAiIdes(
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, List<int>> childrenByPid,
        IReadOnlyDictionary<int, IReadOnlyList<TcpConnectionSample>> socketsByPid,
        IReadOnlyDictionary<IPAddress, string> resolvedRemoteHosts,
        IReadOnlyList<ProjectWorkspace> workspaces,
        Dictionary<int, AgentClassification> classifiedByPid)
    {
        foreach (var (pid, proc) in processByPid)
        {
            if (classifiedByPid.ContainsKey(pid) || IsElectronHelperCommandLine(proc.CommandLine))
            {
                continue;
            }

            var cleanName = KernelProcessGraphService.NormalizeProcessName(proc.ProcessName);
            var imageName = !string.IsNullOrWhiteSpace(proc.MainModulePath)
                ? KernelProcessGraphService.NormalizeProcessName(proc.MainModulePath)
                : cleanName;

            if (!ConditionalAiIdes.Contains(cleanName) && !ConditionalAiIdes.Contains(imageName))
            {
                continue;
            }

            bool isZed = string.Equals(cleanName, "zed", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(imageName, "zed", StringComparison.OrdinalIgnoreCase);
            bool isJetBrains = JetBrainsDisplayNames.TryGetValue(cleanName, out var jbDisplayName) ||
                               JetBrainsDisplayNames.TryGetValue(imageName, out jbDisplayName);
            var indicators = isZed ? ZedAiIndicators
                : isJetBrains ? JetBrainsAiIndicators
                : VsCodeAiExtensionIndicators;

            var discoveredCloud = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var discoveredRemote = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var detectedMarkerLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool hasAiExtensionSignal = false;

            // BFS over non-shell descendants only so an integrated terminal CLI (e.g. pwsh -> claude)
            // never falsely classifies plain Code.exe / Zed.exe as an Agentic IDE.
            var queue = new Queue<int>();
            var visited = new HashSet<int> { pid };
            queue.Enqueue(pid);

            while (queue.Count > 0)
            {
                int currentPid = queue.Dequeue();
                if (processByPid.TryGetValue(currentPid, out var currentProc))
                {
                    var currentClean = KernelProcessGraphService.NormalizeProcessName(currentProc.ProcessName);
                    if (currentPid != pid && ShellWrapperExecutables.Contains(currentClean))
                    {
                        continue;
                    }

                    var text = $"{currentProc.CommandLine} {currentProc.MainModulePath}";
                    foreach (var indicator in indicators)
                    {
                        if (text.Contains(indicator, StringComparison.OrdinalIgnoreCase))
                        {
                            hasAiExtensionSignal = true;
                            detectedMarkerLabels.Add(indicator);
                        }
                    }

                    if (currentProc.LoadedAiModules is { Count: > 0 })
                    {
                        hasAiExtensionSignal = true;
                    }

                    if (currentPid != pid &&
                        classifiedByPid.TryGetValue(currentPid, out var existingChild) &&
                        (existingChild.IsMcpServerChild ||
                         existingChild.IsElectronHelper ||
                         !string.IsNullOrWhiteSpace(existingChild.CloudProvider)))
                    {
                        hasAiExtensionSignal = true;
                    }

                    if (socketsByPid.TryGetValue(currentPid, out var socks))
                    {
                        foreach (var sock in socks)
                        {
                            if (sock.State == TcpTableReader.TcpStateEstablished &&
                                !IPAddress.IsLoopback(sock.RemoteAddress) &&
                                resolvedRemoteHosts.TryGetValue(sock.RemoteAddress, out var host) &&
                                ClassifyCloudProviderHost(host) is { } provider)
                            {
                                hasAiExtensionSignal = true;
                                discoveredCloud.Add(provider);
                                discoveredRemote.Add($"{host}:{sock.RemotePort}");
                            }
                        }
                    }
                }

                if (childrenByPid.TryGetValue(currentPid, out var kids))
                {
                    foreach (var kidPid in kids)
                    {
                        if (!visited.Add(kidPid))
                        {
                            continue;
                        }

                        if (processByPid.TryGetValue(kidPid, out var kidProc))
                        {
                            var kidClean = KernelProcessGraphService.NormalizeProcessName(kidProc.ProcessName);
                            if (ShellWrapperExecutables.Contains(kidClean))
                            {
                                continue;
                            }
                        }

                        queue.Enqueue(kidPid);
                    }
                }
            }

            if (!hasAiExtensionSignal)
            {
                continue;
            }

            string displayName = isZed ? "Zed AI"
                : isJetBrains && !string.IsNullOrWhiteSpace(jbDisplayName) ? jbDisplayName
                : "VS Code Agent";
            string? workingDir = ProjectAttributionEngine.ExtractFolderFromCommandLine(
                proc.CommandLine,
                proc.PebWorkingDirectory,
                workspaces,
                allowPositionalFolder: true);
            if (string.IsNullOrWhiteSpace(workingDir) &&
                !string.IsNullOrWhiteSpace(proc.PebWorkingDirectory) &&
                ProjectAttributionEngine.IsUsefulWorkspacePath(proc.PebWorkingDirectory))
            {
                workingDir = proc.PebWorkingDirectory;
            }

            var matchedWorkspace = ProjectAttributionEngine.MatchWorkspace(workingDir, workspaces);
            var matchedAgent = MatchConfiguredAgent(matchedWorkspace, null, displayName);
            bool isGuarded = matchedAgent?.Connected == true && matchedWorkspace?.GuardEnabled == true;
            if (matchedWorkspace is not null && string.IsNullOrWhiteSpace(workingDir))
            {
                workingDir = matchedWorkspace.Path;
            }

            var primaryCloud = discoveredCloud.Count > 0
                ? string.Join(", ", discoveredCloud.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                : null;
            var runtimes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { displayName };
            if (detectedMarkerLabels.Count > 0 && primaryCloud is null)
            {
                primaryCloud = "AI Extension";
            }

            classifiedByPid[pid] = new AgentClassification(
                Process: proc,
                CleanName: cleanName,
                DisplayName: displayName,
                SourceType: AgentSourceType.IDE,
                AgentArchetype: ArchetypeIde,
                Role: ProcessRole.PrimaryAgent,
                VendorEcosystem: isZed ? "Zed" : isJetBrains ? "JetBrains" : "VS Code",
                RuntimeKind: DetermineRuntimeKind(discoveredCloud, runtimes, new SortedSet<int>(), isKnownLocalCli: true),
                CloudProvider: primaryCloud,
                LocalRuntime: displayName,
                ProviderOrPort: BuildProviderOrPortLabel(primaryCloud, runtimes, new SortedSet<int>(), displayName),
                LocalPorts: new SortedSet<int>(),
                RemoteEndpoints: discoveredRemote,
                WorkingDirectory: workingDir,
                IsElectronHelper: false,
                IsMcpServerChild: false,
                McpServerLabel: null,
                MatchingProxy: null,
                MatchedWorkspace: matchedWorkspace,
                MatchedAgent: matchedAgent,
                IsGuarded: isGuarded,
                IsNonAiServer: false,
                IsAiCandidate: true);
        }
    }

    private static void CollapseRedundantWrapperParents(
        Dictionary<int, AgentClassification> classifiedByPid,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid,
        out Dictionary<int, List<int>> wrapperPidsBySurvivor,
        out Dictionary<int, int> survivorByRemovedWrapperPid)
    {
        wrapperPidsBySurvivor = new Dictionary<int, List<int>>();
        survivorByRemovedWrapperPid = new Dictionary<int, int>();
        var redundantParents = new HashSet<int>();

        foreach (var (childPid, childItem) in classifiedByPid)
        {
            if (childItem.Role != ProcessRole.PrimaryAgent ||
                childItem.IsElectronHelper ||
                childItem.IsMcpServerChild)
            {
                continue;
            }

            var visitedAncestors = new HashSet<int> { childPid };
            int cursorPid = childPid;
            var absorbedPids = new List<int>();

            for (int depth = 0; depth < 8; depth++)
            {
                if (!parentByPid.TryGetValue(cursorPid, out int ancPid) || !visitedAncestors.Add(ancPid))
                {
                    break;
                }

                if (!classifiedByPid.TryGetValue(ancPid, out var ancItem))
                {
                    if (processByPid.TryGetValue(ancPid, out var rawAnc))
                    {
                        var rawAncName = KernelProcessGraphService.NormalizeProcessName(rawAnc.ProcessName);
                        if (KernelProcessGraphService.IsAegisShimExecutablePath(rawAnc.MainModulePath))
                        {
                            absorbedPids.Add(ancPid);
                            cursorPid = ancPid;
                            continue;
                        }

                        if (ShellWrapperExecutables.Contains(rawAncName) ||
                            KernelProcessGraphService.WrapperAndShimProcesses.Contains(rawAncName))
                        {
                            cursorPid = ancPid;
                            continue;
                        }
                    }

                    break;
                }

                if (ancItem.Role == ProcessRole.McpServer || ancItem.IsMcpServerChild)
                {
                    break;
                }

                bool ancIsAegisShim = KernelProcessGraphService.IsAegisShimExecutablePath(ancItem.Process.MainModulePath);
                bool ancIsShellShim = ShellWrapperExecutables.Contains(ancItem.CleanName);
                bool ancIsGenericWrapper =
                    KernelProcessGraphService.WrapperAndShimProcesses.Contains(ancItem.CleanName) &&
                    !KnownAiAgents.ContainsKey(ancItem.CleanName) &&
                    !KnownLocalInferenceRuntimes.ContainsKey(ancItem.CleanName) &&
                    !ConditionalAiIdes.Contains(ancItem.CleanName);

                bool childOwnsPreferredIdentity =
                    KnownAiAgents.ContainsKey(childItem.CleanName) ||
                    (ancItem.Role == ProcessRole.InternalHelper) ||
                    (!HasNamedCliDisplayName(ancItem.DisplayName, ancItem.CleanName) &&
                     HasNamedCliDisplayName(childItem.DisplayName, childItem.CleanName));

                bool compatibleFamily =
                    KnownAiAgents.ContainsKey(childItem.CleanName) ||
                    AreCompatibleVendors(ancItem.VendorEcosystem, childItem.VendorEcosystem, childItem) ||
                    string.Equals(ancItem.DisplayName, childItem.DisplayName, StringComparison.OrdinalIgnoreCase);

                if (ancIsShellShim || ancIsAegisShim || (ancIsGenericWrapper && childOwnsPreferredIdentity && compatibleFamily))
                {
                    redundantParents.Add(ancPid);
                    survivorByRemovedWrapperPid[ancPid] = childPid;
                    if (!ancIsShellShim)
                    {
                        absorbedPids.Add(ancPid);
                    }
                    cursorPid = ancPid;
                    continue;
                }

                break;
            }

            if (absorbedPids.Count > 0)
            {
                wrapperPidsBySurvivor[childPid] = absorbedPids;
            }
        }

        foreach (var redundantPid in redundantParents)
        {
            classifiedByPid.Remove(redundantPid);
        }

        // Resolve transitive wrapper chains (e.g., A -> B -> C where C survived).
        foreach (var keyPid in survivorByRemovedWrapperPid.Keys.ToList())
        {
            int target = survivorByRemovedWrapperPid[keyPid];
            var hopVisited = new HashSet<int> { keyPid };
            while (survivorByRemovedWrapperPid.TryGetValue(target, out int nextTarget) && hopVisited.Add(target))
            {
                target = nextTarget;
            }
            survivorByRemovedWrapperPid[keyPid] = target;
        }

        static bool HasNamedCliDisplayName(string? displayName, string cleanName) =>
            !string.IsNullOrWhiteSpace(displayName) &&
            !displayName.Equals(cleanName, StringComparison.OrdinalIgnoreCase) &&
            !displayName.Equals($"{cleanName} CLI", StringComparison.OrdinalIgnoreCase);
    }

    private int FindFoldingRootPid(
        int pid,
        AgentClassification self,
        IReadOnlyDictionary<int, int> parentByPid,
        IReadOnlyDictionary<int, AgentClassification> classifiedByPid,
        IReadOnlyDictionary<int, ProcessSample>? processByPid = null,
        IReadOnlyDictionary<int, int>? survivorByRemovedWrapperPid = null)
    {
        int current = pid;
        int bestAncestor = pid;
        var visited = new HashSet<int> { pid };
        DateTimeOffset currentStart = self.Process.StartTimeUtc ?? DateTimeOffset.MinValue;
        bool isTerminalPrimaryCli =
            self.Role == ProcessRole.PrimaryAgent &&
            string.Equals(self.AgentArchetype, ArchetypeCli, StringComparison.Ordinal) &&
            !self.IsElectronHelper &&
            !self.IsMcpServerChild;

        for (int depth = 0; depth < 16; depth++)
        {
            int? nextParent = _processGraph.TryResolveNextParentPid(current, parentByPid, currentStart);
            if (nextParent is not > 0 || !visited.Add(nextParent.Value))
            {
                break;
            }

            int parentPid = nextParent.Value;

            if (survivorByRemovedWrapperPid is not null &&
                survivorByRemovedWrapperPid.TryGetValue(parentPid, out int survivorPid) &&
                survivorPid != pid &&
                classifiedByPid.TryGetValue(survivorPid, out var survivorItem) &&
                !survivorItem.IsElectronHelper &&
                !survivorItem.IsMcpServerChild &&
                survivorItem.Role == ProcessRole.PrimaryAgent &&
                (self.IsMcpServerChild || self.Role == ProcessRole.InternalHelper || self.Role == ProcessRole.McpServer))
            {
                bestAncestor = survivorPid;
                break;
            }

            // Never fold a terminal-launched CLI agent (pwsh/cmd/bash -> claude/codex/gemini/agy/...) across
            // the interactive shell boundary into a GUI Desktop App or IDE host.
            if (isTerminalPrimaryCli &&
                processByPid is not null &&
                processByPid.TryGetValue(parentPid, out var rawParent) &&
                ShellWrapperExecutables.Contains(KernelProcessGraphService.NormalizeProcessName(rawParent.ProcessName)))
            {
                break;
            }

            if (classifiedByPid.TryGetValue(parentPid, out var parentItem))
            {
                bool sameIdeFamily =
                    (string.Equals(parentItem.CleanName, self.CleanName, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(parentItem.DisplayName, self.DisplayName, StringComparison.OrdinalIgnoreCase)) &&
                    parentItem.SourceType == AgentSourceType.IDE;

                bool parentIsDesktopAppAndSelfIsInnerTaskOrHelper =
                    string.Equals(parentItem.AgentArchetype, ArchetypeApp, StringComparison.Ordinal) &&
                    !parentItem.IsElectronHelper &&
                    !string.Equals(self.AgentArchetype, ArchetypeApp, StringComparison.Ordinal);

                bool parentIsPrimaryOwner =
                    !parentItem.IsElectronHelper &&
                    !parentItem.IsMcpServerChild &&
                    !ShellWrapperExecutables.Contains(parentItem.CleanName) &&
                    parentItem.Role == ProcessRole.PrimaryAgent;

                bool selfIsChildRuntimeWorkerOfSameCliTree =
                    isTerminalPrimaryCli &&
                    parentIsPrimaryOwner &&
                    !KnownAiAgents.ContainsKey(self.CleanName) &&
                    string.Equals(parentItem.AgentArchetype, ArchetypeCli, StringComparison.Ordinal);

                bool parentIsAgentAndSelfIsFoldableChild =
                    (self.IsMcpServerChild ||
                     self.IsElectronHelper ||
                     self.Role == ProcessRole.InternalHelper ||
                     self.Role == ProcessRole.McpServer ||
                     selfIsChildRuntimeWorkerOfSameCliTree ||
                     (parentIsPrimaryOwner && AreCompatibleVendors(parentItem.VendorEcosystem, self.VendorEcosystem, parentItem))) &&
                    !parentItem.IsElectronHelper &&
                    (parentItem.Role != ProcessRole.McpServer || self.Role == ProcessRole.McpServer || self.IsMcpServerChild);

                if (sameIdeFamily || parentIsAgentAndSelfIsFoldableChild || parentIsDesktopAppAndSelfIsInnerTaskOrHelper)
                {
                    bestAncestor = parentPid;
                }

                // Stop walking once we fold into an owning Agentic App or direct non-helper primary agent
                // (so an MCP server or language_server under IDE -> shell -> CLI stops at the CLI agent, and an inner task under
                // a Desktop App stops at the Desktop App).
                if ((self.IsMcpServerChild || self.Role == ProcessRole.InternalHelper || self.Role == ProcessRole.McpServer || parentIsDesktopAppAndSelfIsInnerTaskOrHelper) &&
                    parentIsPrimaryOwner)
                {
                    break;
                }

                currentStart = parentItem.Process.StartTimeUtc ?? DateTimeOffset.MinValue;
            }

            current = parentPid;
        }

        return bestAncestor;
    }

    private static bool TryFoldDetachedMcpServerIntoPrimary(
        AgentClassification mcp,
        ProcessLineageInfo mcpLineage,
        string? mcpWorkingDir,
        HashSet<string> mcpServerNames,
        List<int> mcpSubtreePids,
        Dictionary<string, DetectedAgentDto> groupedAgents,
        Dictionary<string, (AgentClassification Root, string VendorEcosystem)> sessionMetaByKey)
    {
        string? bestKey = null;
        int bestScore = 0;

        string? normMcpDir = !string.IsNullOrWhiteSpace(mcpWorkingDir)
            ? PolicyEngine.NormalizeWindowsPath(mcpWorkingDir)
            : null;

        foreach (var (key, primaryDto) in groupedAgents)
        {
            if (!sessionMetaByKey.TryGetValue(key, out var meta) ||
                meta.Root.Role != ProcessRole.PrimaryAgent ||
                meta.Root.IsPassiveChatOnly)
            {
                continue;
            }

            string? normPrimaryDir = !string.IsNullOrWhiteSpace(primaryDto.WorkingDirectory)
                ? PolicyEngine.NormalizeWindowsPath(primaryDto.WorkingDirectory)
                : null;

            bool matchedByWorkspaceProxy =
                mcp.MatchingProxy is not null &&
                !string.IsNullOrWhiteSpace(primaryDto.MatchedWorkspaceId) &&
                string.Equals(primaryDto.MatchedWorkspaceId, mcp.MatchingProxy.WorkspaceId, StringComparison.OrdinalIgnoreCase);

            bool sameShell =
                mcpLineage.ShellPid is > 0 &&
                primaryDto.ShellPid is > 0 &&
                mcpLineage.ShellPid == primaryDto.ShellPid;

            bool differentShells =
                mcpLineage.ShellPid is > 0 &&
                primaryDto.ShellPid is > 0 &&
                mcpLineage.ShellPid != primaryDto.ShellPid;

            bool sameFolder =
                !string.IsNullOrWhiteSpace(normMcpDir) &&
                !string.IsNullOrWhiteSpace(normPrimaryDir) &&
                string.Equals(normMcpDir, normPrimaryDir, StringComparison.OrdinalIgnoreCase);

            bool differentFolders =
                !string.IsNullOrWhiteSpace(normMcpDir) &&
                !string.IsNullOrWhiteSpace(normPrimaryDir) &&
                !string.Equals(normMcpDir, normPrimaryDir, StringComparison.OrdinalIgnoreCase);

            int score = 0;
            if (matchedByWorkspaceProxy)
            {
                score = 20;
            }
            else if (sameShell && !differentFolders)
            {
                score = sameFolder ? 15 : 10;
            }
            else if (sameFolder && !differentShells)
            {
                score = 8;
            }

            if (score > bestScore)
            {
                bestScore = score;
                bestKey = key;
            }
        }

        if (bestKey is null)
        {
            return false;
        }

        var target = groupedAgents[bestKey];
        var mergedMcp = new HashSet<string>(target.AttachedMcpServers ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var m in mcpServerNames) mergedMcp.Add(m);

        var mergedChildren = new HashSet<int>(target.ChildPids ?? []);
        mergedChildren.Add(mcp.Process.Pid);
        foreach (var c in mcpSubtreePids) mergedChildren.Add(c);
        mergedChildren.Remove(target.Pid);

        var mergedMcpChildren = new HashSet<int>(target.McpChildPids ?? []);
        mergedMcpChildren.Add(mcp.Process.Pid);
        foreach (var c in mcpSubtreePids) mergedMcpChildren.Add(c);
        mergedMcpChildren.Remove(target.Pid);

        var mcpList = mergedMcp.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        groupedAgents[bestKey] = target with
        {
            IsGuarded = target.IsGuarded || mcp.MatchingProxy is not null,
            GuardedProxyId = target.GuardedProxyId ?? mcp.MatchingProxy?.Id,
            MatchedWorkspaceId = target.MatchedWorkspaceId ?? mcp.MatchedWorkspace?.Id,
            MatchedWorkspaceName = target.MatchedWorkspaceName ?? mcp.MatchedWorkspace?.Name,
            MatchedAgentId = target.MatchedAgentId ?? mcp.MatchedAgent?.Id ?? mcp.MatchingProxy?.AgentId,
            AttachedMcpCount = mcpList.Count,
            AttachedMcpServers = mcpList,
            ChildPids = [.. mergedChildren.OrderBy(p => p)],
            McpChildPids = [.. mergedMcpChildren.OrderBy(p => p)],
            ActiveToolCount = Math.Max(target.ActiveToolCount, mcp.MatchedAgent?.Permissions.Count ?? 0)
        };

        return true;
    }

    private static bool TryFoldDetachedHelperIntoPrimary(
        AgentClassification helper,
        string? helperWorkingDir,
        HashSet<string> helperCloudProviders,
        HashSet<string> helperRemoteEndpoints,
        SortedSet<int> helperPorts,
        HashSet<string> helperMcpServers,
        List<int> helperChildPids,
        List<int> helperMcpChildPids,
        Dictionary<string, DetectedAgentDto> groupedAgents,
        Dictionary<string, (AgentClassification Root, string VendorEcosystem)> sessionMetaByKey)
    {
        string? bestKey = null;
        int bestScore = 0;

        foreach (var (key, primaryDto) in groupedAgents)
        {
            if (!sessionMetaByKey.TryGetValue(key, out var meta) ||
                meta.Root.Role != ProcessRole.PrimaryAgent)
            {
                continue;
            }

            bool matchedByWorkspaceProxy =
                helper.MatchingProxy is not null &&
                !string.IsNullOrWhiteSpace(primaryDto.MatchedWorkspaceId) &&
                string.Equals(primaryDto.MatchedWorkspaceId, helper.MatchingProxy.WorkspaceId, StringComparison.OrdinalIgnoreCase);

            if (!matchedByWorkspaceProxy &&
                !AreCompatibleVendors(meta.VendorEcosystem, helper.VendorEcosystem, meta.Root))
            {
                continue;
            }

            int score = matchedByWorkspaceProxy ? 15 : 1;
            if (!matchedByWorkspaceProxy)
            {
                if (!string.IsNullOrWhiteSpace(helperWorkingDir) &&
                    !string.IsNullOrWhiteSpace(primaryDto.WorkingDirectory) &&
                    string.Equals(
                        PolicyEngine.NormalizeWindowsPath(helperWorkingDir),
                        PolicyEngine.NormalizeWindowsPath(primaryDto.WorkingDirectory),
                        StringComparison.OrdinalIgnoreCase))
                {
                    score = 10;
                }
                else if (string.IsNullOrWhiteSpace(helperWorkingDir) &&
                         !string.IsNullOrWhiteSpace(primaryDto.WorkingDirectory))
                {
                    // Prefer folding neutral/null-CWD helpers into an active primary session holding a real project path.
                    score = 5;
                }
            }

            if (score > bestScore)
            {
                bestScore = score;
                bestKey = key;
            }
        }

        if (bestKey is null)
        {
            return false;
        }

        var target = groupedAgents[bestKey];
        var mergedMcp = new HashSet<string>(target.AttachedMcpServers ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var m in helperMcpServers) mergedMcp.Add(m);

        var mergedChildren = new HashSet<int>(target.ChildPids ?? []);
        mergedChildren.Add(helper.Process.Pid);
        foreach (var c in helperChildPids) mergedChildren.Add(c);
        mergedChildren.Remove(target.Pid);

        var mergedMcpChildren = new HashSet<int>(target.McpChildPids ?? []);
        foreach (var m in helperMcpChildPids) mergedMcpChildren.Add(m);
        mergedMcpChildren.Remove(target.Pid);

        var mergedPorts = new SortedSet<int>(target.LocalPorts);
        foreach (var p in helperPorts) mergedPorts.Add(p);

        var mergedRemote = new HashSet<string>(target.RemoteEndpoints, StringComparer.OrdinalIgnoreCase);
        foreach (var r in helperRemoteEndpoints) mergedRemote.Add(r);

        var mergedClouds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddSplitValues(target.CloudProvider, mergedClouds);
        foreach (var c in helperCloudProviders) mergedClouds.Add(c);

        var mergedLocals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddSplitValues(target.LocalRuntime, mergedLocals);

        var primaryCloud = mergedClouds.Count > 0
            ? string.Join(", ", mergedClouds.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            : null;

        var mcpList = mergedMcp.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        var runtimeKind = DetermineRuntimeKind(
            mergedClouds,
            mergedLocals,
            mergedPorts,
            isKnownLocalCli: target.SourceType is AgentSourceType.CLI or AgentSourceType.IDE);

        groupedAgents[bestKey] = target with
        {
            IsGuarded = target.IsGuarded || helper.IsGuarded || helper.MatchingProxy is not null,
            GuardedProxyId = target.GuardedProxyId ?? helper.MatchingProxy?.Id,
            MatchedWorkspaceId = target.MatchedWorkspaceId ?? helper.MatchedWorkspace?.Id,
            MatchedWorkspaceName = target.MatchedWorkspaceName ?? helper.MatchedWorkspace?.Name,
            MatchedAgentId = target.MatchedAgentId ?? helper.MatchedAgent?.Id ?? helper.MatchingProxy?.AgentId,
            RuntimeKind = runtimeKind,
            CloudProvider = primaryCloud,
            ProviderOrPort = BuildProviderOrPortLabel(primaryCloud, mergedLocals, mergedPorts, target.Name),
            LocalPorts = [.. mergedPorts],
            RemoteEndpoints = [.. mergedRemote.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)],
            AttachedMcpCount = mcpList.Count,
            AttachedMcpServers = mcpList,
            ChildPids = [.. mergedChildren.OrderBy(p => p)],
            McpChildPids = [.. mergedMcpChildren.OrderBy(p => p)],
            ActiveToolCount = Math.Max(target.ActiveToolCount, helper.MatchedAgent?.Permissions.Count ?? 0)
        };

        return true;
    }

    private static bool TryFoldDetachedInnerTaskWorkerIntoDesktopApp(
        AgentClassification worker,
        string workerWorkingDir,
        HashSet<string> workerClouds,
        HashSet<string> workerRemote,
        SortedSet<int> workerPorts,
        HashSet<string> workerMcpServers,
        List<int> workerChildPids,
        Dictionary<string, DetectedAgentDto> groupedAgents,
        Dictionary<string, (AgentClassification Root, string VendorEcosystem)> sessionMetaByKey)
    {
        var normWorkerDir = PolicyEngine.NormalizeWindowsPath(workerWorkingDir);

        foreach (var (key, primaryDto) in groupedAgents)
        {
            if (!string.Equals(primaryDto.AgentArchetype, ArchetypeApp, StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(primaryDto.WorkingDirectory) ||
                string.IsNullOrWhiteSpace(primaryDto.InnerTaskAgent))
            {
                continue;
            }

            if (!string.Equals(PolicyEngine.NormalizeWindowsPath(primaryDto.WorkingDirectory), normWorkerDir, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool sameInnerIdentity =
                string.Equals(primaryDto.InnerTaskAgent, worker.DisplayName, StringComparison.OrdinalIgnoreCase) ||
                (primaryDto.InnerTaskAgent.Contains("Claude", StringComparison.OrdinalIgnoreCase) &&
                 worker.DisplayName.Contains("Claude", StringComparison.OrdinalIgnoreCase)) ||
                (primaryDto.InnerTaskAgent.Contains("Codex", StringComparison.OrdinalIgnoreCase) &&
                 worker.DisplayName.Contains("Codex", StringComparison.OrdinalIgnoreCase)) ||
                (primaryDto.InnerTaskAgent.Contains("Antigravity", StringComparison.OrdinalIgnoreCase) &&
                 worker.DisplayName.Contains("Antigravity", StringComparison.OrdinalIgnoreCase));

            if (!sameInnerIdentity)
            {
                continue;
            }

            _ = sessionMetaByKey;
            var mergedMcp = new HashSet<string>(primaryDto.AttachedMcpServers ?? [], StringComparer.OrdinalIgnoreCase);
            foreach (var m in workerMcpServers) mergedMcp.Add(m);

            var mergedChildren = new HashSet<int>(primaryDto.ChildPids ?? []);
            mergedChildren.Add(worker.Process.Pid);
            foreach (var c in workerChildPids) mergedChildren.Add(c);
            mergedChildren.Remove(primaryDto.Pid);

            var mergedPorts = new SortedSet<int>(primaryDto.LocalPorts);
            foreach (var p in workerPorts) mergedPorts.Add(p);

            var mergedRemote = new HashSet<string>(primaryDto.RemoteEndpoints, StringComparer.OrdinalIgnoreCase);
            foreach (var r in workerRemote) mergedRemote.Add(r);

            var mergedClouds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddSplitValues(primaryDto.CloudProvider, mergedClouds);
            foreach (var c in workerClouds) mergedClouds.Add(c);

            var mcpList = mergedMcp.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            groupedAgents[key] = primaryDto with
            {
                CloudProvider = mergedClouds.Count > 0 ? string.Join(", ", mergedClouds.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)) : null,
                LocalPorts = [.. mergedPorts],
                RemoteEndpoints = [.. mergedRemote.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)],
                AttachedMcpCount = mcpList.Count,
                AttachedMcpServers = mcpList,
                ChildPids = [.. mergedChildren.OrderBy(p => p)]
            };

            return true;
        }

        return false;
    }

    private static readonly HashSet<string> VerifiedTopLevelGuiAppsAndIdes = new(
        new[]
        {
            "antigravity",
            "antigravityide",
            "cursor",
            "windsurf",
            "claude",
            "chatgpt",
            "codex",
            "lm studio",
            "lmstudio",
            "ollama app",
            "jan",
            "anythingllm",
            "anythingllm desktop",
            "msty",
            "cherry studio",
            "cherrystudio",
            "trae",
            "kiro",
            "zed",
            "code",
            "code - insiders"
        }.Concat(JetBrainsDisplayNames.Keys),
        StringComparer.OrdinalIgnoreCase);

    private static bool AreCompatibleVendors(
        string primaryVendor,
        string helperVendor,
        AgentClassification primaryRoot)
    {
        if (primaryRoot.IsPassiveChatOnly)
        {
            return false;
        }

        if (string.Equals(primaryVendor, helperVendor, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Cross-ecosystem folding: Google / Gemini helpers fold into Antigravity primaries,
        // Anthropic into Claude, OpenAI into Codex/ChatGPT, and Copilot into VS Code.
        static bool MatchesFamily(string vendor, string a, string b) =>
            vendor.Contains(a, StringComparison.OrdinalIgnoreCase) ||
            vendor.Contains(b, StringComparison.OrdinalIgnoreCase);

        if (MatchesFamily(primaryVendor, "Antigravity", "Google") &&
            MatchesFamily(helperVendor, "Antigravity", "Google"))
        {
            return true;
        }

        if (MatchesFamily(primaryVendor, "Anthropic", "Claude") &&
            MatchesFamily(helperVendor, "Anthropic", "Claude"))
        {
            return true;
        }

        if ((MatchesFamily(primaryVendor, "OpenAI", "Codex") || primaryVendor.Contains("ChatGPT", StringComparison.OrdinalIgnoreCase)) &&
            (MatchesFamily(helperVendor, "OpenAI", "Codex") || helperVendor.Contains("ChatGPT", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if ((MatchesFamily(primaryVendor, "VS Code", "Copilot")) &&
            (MatchesFamily(helperVendor, "VS Code", "Copilot")))
        {
            return true;
        }

        _ = primaryRoot;
        return false;
    }

    private static bool IsInternalHelperBinaryOrLocation(
        string cleanName,
        string imageName,
        string? commandLine,
        string? mainModulePath)
    {
        if (HasInternalHelperBinaryPattern(cleanName, imageName))
        {
            return true;
        }

        if (PathContainsHiddenDotDirectory(mainModulePath))
        {
            return true;
        }

        bool verifiedGui = VerifiedTopLevelGuiAppsAndIdes.Contains(cleanName) ||
                           VerifiedTopLevelGuiAppsAndIdes.Contains(imageName);
        if (PathInAppDataProgramsOrRoaming(mainModulePath) && !verifiedGui)
        {
            return true;
        }

        if (!KnownAiAgents.ContainsKey(cleanName) &&
            !KnownLocalInferenceRuntimes.ContainsKey(cleanName) &&
            !ConditionalAiIdes.Contains(cleanName) &&
            ExecutesFromDotDirectoryOrAppPrograms(commandLine, null) &&
            !HasExplicitCliPackageEntrypoint(commandLine))
        {
            return true;
        }

        return false;
    }

    private static bool IsVerifiedUserCliInstallPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = path.Replace('/', '\\');
        return normalized.Contains(@"\github cli\extensions\gh-copilot\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\appdata\roaming\npm\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\.local\bin\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\.bun\bin\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\.cargo\bin\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\.copilot\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\winget\links\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool PathContainsHiddenDotDirectory(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string[] dotDirs =
        [
            @"\.gemini\", "/.gemini/",
            @"\.claude\", "/.claude/",
            @"\.codex\", "/.codex/",
            @"\.cursor\", "/.cursor/",
            @"\.vscode\", "/.vscode/",
            @"\.antigravity\", "/.antigravity/",
            @"\.config\", "/.config/",
            @"\.local\", "/.local/",
            @"\.cache\", "/.cache/",
            @"\.copilot\", "/.copilot/"
        ];

        return dotDirs.Any(d => path.Contains(d, StringComparison.OrdinalIgnoreCase));
    }

    private static bool PathInAppDataProgramsOrRoaming(string? path) =>
        !string.IsNullOrWhiteSpace(path) &&
        (path.Contains(@"\appdata\local\programs\", StringComparison.OrdinalIgnoreCase) ||
         path.Contains(@"\appdata\roaming\", StringComparison.OrdinalIgnoreCase));

    private static string InferVendorEcosystem(
        string cleanName,
        string imageName,
        string? commandLine,
        string? mainModulePath,
        HashSet<string> cloudProviders,
        string displayName)
    {
        var combined = $"{cleanName} {imageName} {mainModulePath} {commandLine} {displayName}".ToLowerInvariant();

        if (combined.Contains("antigravity") || ContainsWordToken(combined, "agy"))
        {
            return "Antigravity";
        }

        if (combined.Contains(@"\.claude\") || combined.Contains("/.claude/") ||
            combined.Contains("claude") || cloudProviders.Any(c => c.Contains("Anthropic", StringComparison.OrdinalIgnoreCase)))
        {
            return "Anthropic";
        }

        if (combined.Contains(@"\.codex\") || combined.Contains("/.codex/") ||
            combined.Contains("codex") || combined.Contains("chatgpt") ||
            cloudProviders.Any(c => c.Contains("OpenAI", StringComparison.OrdinalIgnoreCase)))
        {
            return "OpenAI";
        }

        if (combined.Contains(@"\.gemini\") || combined.Contains("/.gemini/") ||
            combined.Contains("gemini") ||
            cloudProviders.Any(c => c.Contains("Google", StringComparison.OrdinalIgnoreCase)))
        {
            return "Google";
        }

        if (combined.Contains(@"\.cursor\") || combined.Contains("/.cursor/") || combined.Contains("cursor"))
        {
            return "Cursor";
        }

        if (combined.Contains("windsurf"))
        {
            return "Windsurf";
        }

        if (combined.Contains(@"\.vscode\") || combined.Contains("/.vscode/") || combined.Contains("copilot"))
        {
            return "VS Code";
        }

        if (JetBrainsDisplayNames.ContainsKey(cleanName) || JetBrainsDisplayNames.ContainsKey(imageName) || combined.Contains("jetbrains"))
        {
            return "JetBrains";
        }

        if (combined.Contains("trae")) return "Trae";
        if (combined.Contains("kiro")) return "Kiro";
        if (combined.Contains("zed")) return "Zed";

        return cleanName;
    }

    private static bool HasInternalHelperBinaryPattern(string cleanName, string imageName)
    {
        static bool Matches(string n) =>
            !string.IsNullOrWhiteSpace(n) &&
            (n.Contains("language_server", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("language-server", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("lsp", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("helper", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("worker", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("crashpad", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("updater", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("broker", StringComparison.OrdinalIgnoreCase) ||
             n.Contains("rpc-server", StringComparison.OrdinalIgnoreCase));

        return Matches(cleanName) || Matches(imageName);
    }

    private static bool ExecutesFromDotDirectoryOrAppPrograms(string? commandLine, string? mainModulePath)
    {
        var combined = $"{mainModulePath} {commandLine}";
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        return PathContainsHiddenDotDirectory(combined) || PathInAppDataProgramsOrRoaming(combined);
    }

    private static bool HasExplicitCliPackageEntrypoint(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        var normalized = commandLine.Replace('\\', '/');
        return normalized.Contains("@anthropic-ai/claude-code", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("claude-code", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("@openai/codex", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("@google/gemini-cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("gemini-cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("@antigravity/cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("antigravity-cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("opencode-ai", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("@github/copilot", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("@githubnext/github-copilot-cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("github-copilot-cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("copilot-cli", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("@aws/amazon-q-developer-cli", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasAncestorProcessNamed(
        int pid,
        string targetCleanName,
        IReadOnlyDictionary<int, ProcessSample> processByPid,
        IReadOnlyDictionary<int, int> parentByPid)
    {
        var visited = new HashSet<int> { pid };
        int current = pid;
        for (int depth = 0; depth < 8 && parentByPid.TryGetValue(current, out int parentPid) && parentPid > 0; depth++)
        {
            if (!visited.Add(parentPid))
            {
                break;
            }

            if (processByPid.TryGetValue(parentPid, out var parentProc))
            {
                var pName = KernelProcessGraphService.NormalizeProcessName(parentProc.ProcessName);
                if (string.Equals(pName, targetCleanName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            current = parentPid;
        }

        return false;
    }

    private static bool IsEmbeddedIdeCopilotWorker(string? commandLine, string? imagePathName)
    {
        var combined = $"{imagePathName} {commandLine}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        if (combined.Contains("copilot-language-server", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains(@"\.vscode\extensions\", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("/.vscode/extensions/", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains(@"\.vscode-insiders\extensions\", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("/.vscode-insiders/extensions/", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains(@"\Microsoft Visual Studio\", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("/Microsoft Visual Studio/", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("VSGitHubCopilotLogs", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("COPILOT_SDK_AUTH_TOKEN", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // SDK/IDE headless stdio workers (never an interactive user CLI launch)
        return combined.Contains("--headless", StringComparison.OrdinalIgnoreCase) &&
               combined.Contains("--stdio", StringComparison.OrdinalIgnoreCase) &&
               ContainsWordToken(combined, "copilot");
    }

    private static bool IsGitHubCopilotCliInvocation(string? commandLine, string? imagePathName)
    {
        var combined = $"{imagePathName} {commandLine}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        // Never treat IDE-embedded Copilot extensions, Visual Studio CopilotCli SDK workers,
        // or copilot-language-server as standalone GitHub Copilot CLI.
        if (IsEmbeddedIdeCopilotWorker(commandLine, imagePathName))
        {
            return false;
        }

        if (combined.Contains("@github/copilot", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("@githubnext/github-copilot-cli", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("github-copilot-cli", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("copilot-cli", StringComparison.OrdinalIgnoreCase) ||
            HasCliEntrypointToken(commandLine, imagePathName, "copilot") ||
            HasCliEntrypointToken(commandLine, imagePathName, "gh-copilot"))
        {
            return true;
        }

        // Check `gh copilot ...` strictly by binary + first non-flag subcommand token so
        // normal `gh pr`, `gh repo`, `gh auth`, `gh issue` commands are never matched.
        var imgName = !string.IsNullOrWhiteSpace(imagePathName)
            ? KernelProcessGraphService.NormalizeProcessName(imagePathName)
            : string.Empty;

        var tokens = string.IsNullOrWhiteSpace(commandLine)
            ? []
            : TokenizeArguments(commandLine).ToList();

        bool startsWithGh = string.Equals(imgName, "gh", StringComparison.OrdinalIgnoreCase) ||
                            (tokens.Count > 0 && string.Equals(
                                KernelProcessGraphService.NormalizeProcessName(tokens[0]),
                                "gh",
                                StringComparison.OrdinalIgnoreCase));

        if (!startsWithGh || tokens.Count == 0)
        {
            return false;
        }

        // Skip token 0 (gh executable), find the first non-flag subcommand token.
        int startIndex = string.Equals(
            KernelProcessGraphService.NormalizeProcessName(tokens[0]),
            "gh",
            StringComparison.OrdinalIgnoreCase) ? 1 : 0;

        for (int i = startIndex; i < tokens.Count; i++)
        {
            var tok = tokens[i];
            if (string.IsNullOrWhiteSpace(tok) || tok.StartsWith('-'))
            {
                continue;
            }

            return string.Equals(tok, "copilot", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool IsAmazonQCliInvocation(string? commandLine, string? imagePathName)
    {
        var combined = $"{imagePathName} {commandLine}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        if (combined.Contains("@aws/amazon-q-developer-cli", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("amazon-q", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("AmazonQ", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!HasCliEntrypointToken(commandLine, imagePathName, "q"))
        {
            return false;
        }

        // Only match single-letter `q` when paired with `q chat` / `q inline` / CLI install bin path to avoid noise.
        return ContainsWordToken(commandLine ?? string.Empty, "chat") ||
               IsVerifiedUserCliInstallPath(imagePathName ?? commandLine);
    }

    private static bool IsLikelyNonAiServer(string cleanName, string imageName, string? commandLine)
    {
        if (NonAiServerProcessNames.Any(s => string.Equals(s, cleanName, StringComparison.OrdinalIgnoreCase) ||
                                             string.Equals(s, imageName, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        foreach (var indicator in NonAiServerCmdIndicators)
        {
            if (commandLine.Contains(indicator, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static (
        string? DisplayName,
        AgentSourceType? SourceType,
        string? DefaultCloudProvider,
        bool IsAiMatch,
        bool IsInferenceMatch,
        bool IsMcpChild,
        string? McpLabel,
        string? Archetype,
        bool IsInternalHelper) ClassifyCommandLineStrict(
            string? commandLine,
            string? imagePathName = null,
            PeSubsystemKind subsystem = PeSubsystemKind.Unknown,
            bool hasShellAncestor = false)
    {
        var combined = $"{imagePathName} {commandLine}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
        {
            return (null, null, null, false, false, false, null, null, false);
        }

        // Strict local inference runtimes first (vllm, llama_cpp.server, litellm, sglang, ollama, llama-server)
        if (combined.Contains("llama_cpp.server", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("llama-server", StringComparison.OrdinalIgnoreCase))
        {
            return ("llama.cpp", AgentSourceType.LocalModel, null, false, true, false, null, ArchetypeCli, false);
        }

        if (ContainsWordToken(combined, "vllm"))
        {
            return ("vLLM", AgentSourceType.LocalModel, null, false, true, false, null, ArchetypeCli, false);
        }

        if (ContainsWordToken(combined, "litellm"))
        {
            return ("LiteLLM", AgentSourceType.LocalModel, null, false, true, false, null, ArchetypeCli, false);
        }

        if (ContainsWordToken(combined, "sglang"))
        {
            return ("SGLang", AgentSourceType.LocalModel, null, false, true, false, null, ArchetypeCli, false);
        }

        if (combined.Contains("ollama app", StringComparison.OrdinalIgnoreCase))
        {
            return ("Ollama Desktop", AgentSourceType.LocalModel, null, false, true, false, null, ArchetypeApp, false);
        }

        if (ContainsWordToken(combined, "ollama"))
        {
            return ("Ollama", AgentSourceType.LocalModel, null, false, true, false, null, ArchetypeCli, false);
        }

        // Known MCP server processes (AegisX.McpProxy, npx/bunx/uvx/uv run/node/python MCP servers & cmd shims)
        // Must NEVER receive Agentic CLI archetype.
        if (IsMcpServerInvocation(commandLine, imagePathName))
        {
            var mcpName = ExtractMcpServerLabel(commandLine, imagePathName) ?? "mcp-stdio";
            return (mcpName, AgentSourceType.CLI, null, false, false, true, mcpName, ArchetypeMcpServer, true);
        }

        var imgClean = !string.IsNullOrWhiteSpace(imagePathName)
            ? KernelProcessGraphService.NormalizeProcessName(imagePathName)
            : string.Empty;

        bool allowCliMatches = subsystem != PeSubsystemKind.WindowsGui;
        bool isKnownCliLocationOrPackage =
            allowCliMatches &&
            !HasInternalHelperBinaryPattern(imgClean, imgClean) &&
            (hasShellAncestor ||
             HasExplicitCliPackageEntrypoint(commandLine) ||
             IsVerifiedUserCliInstallPath(imagePathName ?? commandLine));

        // Classify Internal Helpers BEFORE Primary CLI/IDE/App matching ONLY when not a verified user CLI launch.
        if (!isKnownCliLocationOrPackage &&
            IsInternalHelperBinaryOrLocation(imgClean, imgClean, commandLine, imagePathName))
        {
            string? inferredProvider = combined.Contains("anthropic", StringComparison.OrdinalIgnoreCase) || combined.Contains(".claude", StringComparison.OrdinalIgnoreCase)
                ? "Anthropic"
                : combined.Contains("openai", StringComparison.OrdinalIgnoreCase) || combined.Contains(".codex", StringComparison.OrdinalIgnoreCase)
                    ? "OpenAI"
                    : combined.Contains("gemini", StringComparison.OrdinalIgnoreCase) || combined.Contains("antigravity", StringComparison.OrdinalIgnoreCase)
                        ? "Google Gemini"
                        : null;
            return (null, null, inferredProvider, false, false, false, null, null, true);
        }

        if (HasInternalHelperBinaryPattern(imgClean, imgClean))
        {
            return (null, null, null, false, false, false, null, null, true);
        }

        // Visual Studio's embedded headless Copilot SDK worker (devenv.exe -> CopilotCli\copilot.exe --headless --stdio)
        // must remain an internal IDE helper and never trigger CLI Agent prompts or notifications.
        if (IsEmbeddedIdeCopilotWorker(commandLine, imagePathName) &&
            (combined.Contains(@"\Microsoft Visual Studio\", StringComparison.OrdinalIgnoreCase) ||
             combined.Contains("/Microsoft Visual Studio/", StringComparison.OrdinalIgnoreCase) ||
             combined.Contains("VSGitHubCopilotLogs", StringComparison.OrdinalIgnoreCase) ||
             combined.Contains("COPILOT_SDK_AUTH_TOKEN", StringComparison.OrdinalIgnoreCase)))
        {
            return (null, null, "GitHub Copilot", false, false, false, null, null, true);
        }

        // Verified wrapper AI CLI commands (strict top-level executable/entrypoint only, never WindowsGui binaries)
        if (allowCliMatches && IsGitHubCopilotCliInvocation(commandLine, imagePathName))
        {
            return ("GitHub Copilot CLI", AgentSourceType.CLI, "GitHub Copilot", true, false, false, null, ArchetypeCli, false);
        }

        var normalizedCombined = combined.Replace('\\', '/');
        if (allowCliMatches &&
            (normalizedCombined.Contains("@antigravity/cli", StringComparison.OrdinalIgnoreCase) ||
             normalizedCombined.Contains("antigravity-cli", StringComparison.OrdinalIgnoreCase) ||
             HasCliEntrypointToken(commandLine, imagePathName, "agy")))
        {
            return ("Antigravity CLI", AgentSourceType.CLI, "Google Gemini / Vertex", true, false, false, null, ArchetypeCli, false);
        }

        if (combined.Contains("antigravity", StringComparison.OrdinalIgnoreCase))
        {
            bool isGuiIde = !string.IsNullOrWhiteSpace(imagePathName) &&
                            IsAntigravityIdeProcess(new ProcessSample(0, "antigravity", commandLine, imagePathName));
            bool isGuiApp = !string.IsNullOrWhiteSpace(imagePathName) &&
                            string.Equals(imgClean, "antigravity", StringComparison.OrdinalIgnoreCase) &&
                            !isGuiIde;

            if (isGuiIde)
            {
                return ("Antigravity IDE", AgentSourceType.IDE, "Google Gemini / Vertex", true, false, false, null, ArchetypeIde, false);
            }

            if (isGuiApp)
            {
                return ("Antigravity", AgentSourceType.CloudAgent, "Google Gemini / Vertex", true, false, false, null, ArchetypeApp, false);
            }

            if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "antigravity"))
            {
                return ("Antigravity CLI", AgentSourceType.CLI, "Google Gemini / Vertex", true, false, false, null, ArchetypeCli, false);
            }
        }

        if (allowCliMatches &&
            (normalizedCombined.Contains("@anthropic-ai/claude-code", StringComparison.OrdinalIgnoreCase) ||
             HasCliEntrypointToken(commandLine, imagePathName, "claude")))
        {
            return ("Claude Code", AgentSourceType.CLI, "Anthropic", true, false, false, null, ArchetypeCli, false);
        }

        // Check CLI sub-variants (cursor-agent, kiro-cli) before matching Cursor IDE / Kiro IDE.
        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "cursor-agent"))
        {
            return ("Cursor CLI", AgentSourceType.CLI, "OpenAI / Anthropic", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "kiro-cli"))
        {
            return ("Kiro CLI", AgentSourceType.CLI, "Anthropic", true, false, false, null, ArchetypeCli, false);
        }

        if (ContainsWordToken(combined, "cursor"))
        {
            return ("Cursor Agent", AgentSourceType.IDE, "OpenAI / Anthropic", true, false, false, null, ArchetypeIde, false);
        }

        if (ContainsWordToken(combined, "windsurf"))
        {
            return ("Windsurf Agent", AgentSourceType.IDE, "Cloud AI", true, false, false, null, ArchetypeIde, false);
        }

        if (HasCliEntrypointToken(commandLine, imagePathName, "trae"))
        {
            return ("Trae IDE", AgentSourceType.IDE, "Cloud AI", true, false, false, null, ArchetypeIde, false);
        }

        if (HasCliEntrypointToken(commandLine, imagePathName, "kiro"))
        {
            return ("Kiro IDE", AgentSourceType.IDE, "Anthropic", true, false, false, null, ArchetypeIde, false);
        }

        if (combined.Contains("copilot-language-server", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("github.copilot", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("saoudrizwan.claude-dev", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("rooveterinaryinc.roo-cline", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("continue.continue", StringComparison.OrdinalIgnoreCase))
        {
            return ("VS Code Agent", AgentSourceType.IDE, "AI Extension", true, false, false, null, ArchetypeIde, false);
        }

        if (allowCliMatches && IsExplicitGeminiCliInvocation(commandLine, imagePathName))
        {
            return ("Gemini CLI", AgentSourceType.CLI, "Google Gemini", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches &&
            (combined.Contains("opencode-ai", StringComparison.OrdinalIgnoreCase) ||
             HasCliEntrypointToken(commandLine, imagePathName, "opencode")))
        {
            return ("OpenCode CLI", AgentSourceType.CLI, null, true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "hermes"))
        {
            return ("Hermes Agent", AgentSourceType.CLI, null, true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "aider"))
        {
            return ("Aider CLI", AgentSourceType.CLI, null, true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "cline"))
        {
            return ("Cline Agent", AgentSourceType.CLI, null, true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "goose"))
        {
            return ("Goose Agent", AgentSourceType.CLI, null, true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "auggie"))
        {
            return ("Auggie CLI", AgentSourceType.CLI, "Cloud AI", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "amp"))
        {
            return ("Amp CLI", AgentSourceType.CLI, "Cloud AI", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "crush"))
        {
            return ("Crush CLI", AgentSourceType.CLI, "Cloud AI", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "plandex"))
        {
            return ("Plandex CLI", AgentSourceType.CLI, "Cloud AI", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "continue"))
        {
            return ("Continue CLI", AgentSourceType.CLI, "Cloud AI", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && HasCliEntrypointToken(commandLine, imagePathName, "droid"))
        {
            return ("Droid CLI", AgentSourceType.CLI, "Cloud AI", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches && IsAmazonQCliInvocation(commandLine, imagePathName))
        {
            return ("Amazon Q CLI", AgentSourceType.CLI, "AWS Bedrock", true, false, false, null, ArchetypeCli, false);
        }

        if (allowCliMatches &&
            (normalizedCombined.Contains("@openai/codex", StringComparison.OrdinalIgnoreCase) ||
             HasCliEntrypointToken(commandLine, imagePathName, "codex")))
        {
            return ("Codex CLI", AgentSourceType.CLI, "OpenAI", true, false, false, null, ArchetypeCli, false);
        }

        return (null, null, null, false, false, false, null, null, false);
    }

    internal static bool IsMcpServerInvocation(string? commandLine, string? imagePathName = null)
    {
        var imgClean = !string.IsNullOrWhiteSpace(imagePathName)
            ? KernelProcessGraphService.NormalizeProcessName(imagePathName)
            : string.Empty;

        if (string.Equals(imgClean, "aegisx.mcpproxy", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(imgClean) && KnownAiAgents.ContainsKey(imgClean))
        {
            return false;
        }

        var combined = $"{imagePathName} {commandLine}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        if (combined.Contains("AegisX.McpProxy", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return IsMcpPackageOrScriptToken(imgClean);
        }

        var tokens = TokenizeArguments(commandLine).ToList();
        bool expectingEntrypoint = true;
        bool skipNextValue = false;

        for (int i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i].Trim();
            if (string.IsNullOrWhiteSpace(token))
            {
                continue;
            }

            if (skipNextValue)
            {
                skipNextValue = false;
                continue;
            }

            if (token.StartsWith('-') || token.StartsWith('/'))
            {
                if (token.Equals("/c", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("/k", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-c", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-m", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-y", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("--yes", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-Command", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-File", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-NoProfile", StringComparison.OrdinalIgnoreCase))
                {
                    // Entrypoint follows immediately without consuming an extra value token.
                }
                else if ((token.Equals("--from", StringComparison.OrdinalIgnoreCase) ||
                          token.Equals("--with", StringComparison.OrdinalIgnoreCase) ||
                          token.Equals("--package", StringComparison.OrdinalIgnoreCase) ||
                          token.Equals("-p", StringComparison.OrdinalIgnoreCase)) &&
                         i + 1 < tokens.Count &&
                         IsMcpPackageOrScriptToken(tokens[i + 1]))
                {
                    return true;
                }
                else if (!token.Contains('=') && i + 1 < tokens.Count && !tokens[i + 1].StartsWith('-') && !tokens[i + 1].StartsWith('/'))
                {
                    // Skip values for flags (--directory, --from, --mcp-config, --cwd, etc.)
                    // while preserving whether we are still waiting for the primary entrypoint.
                    skipNextValue = true;
                }

                continue;
            }

            var normalizedTok = token.Replace('/', '\\');
            if (!expectingEntrypoint)
            {
                // Still recognize explicit MCP SDK module/server args after entrypoint (e.g. `node server.js @modelcontextprotocol/sdk`).
                if (normalizedTok.Contains("@modelcontextprotocol\\", StringComparison.OrdinalIgnoreCase) ||
                    normalizedTok.Contains("fastmcp", StringComparison.OrdinalIgnoreCase) ||
                    normalizedTok.Contains("mcp.server", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                continue;
            }

            var fileName = Path.GetFileName(token);
            if (IsMcpRunnerExecutable(fileName) ||
                (i > 0 && string.Equals(fileName, "run", StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(Path.GetFileNameWithoutExtension(tokens[i - 1]), "uv", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (IsMcpPackageOrScriptToken(token))
            {
                return true;
            }

            // First non-runner entrypoint token (e.g., `claude`, `codex`, `train.py`) resolved.
            expectingEntrypoint = false;
        }

        return false;
    }

    private static bool IsMcpRunnerExecutable(string fileName) =>
        fileName.Equals("node", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("node.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("nodejs", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("nodejs.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("npx", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("npx.cmd", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("npm.cmd", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("pnpm", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("pnpm.cmd", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("bun", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("bun.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("bunx", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("bunx.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("tsx", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("ts-node", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("uv", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("uv.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("uvx", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("uvx.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("pipx", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("python", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("python.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("python3", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("python3.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("pythonw", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("cmd", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("pwsh", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("powershell", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("bash", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("sh", StringComparison.OrdinalIgnoreCase);

    private static bool IsMcpPackageOrScriptToken(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
        {
            return false;
        }

        var normalized = rawToken.Trim().Replace('/', '\\');
        if (normalized.Contains("AegisX.McpProxy", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains(@"@modelcontextprotocol\", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("mcp-server", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("mcp_server", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("mcp.server", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("fastmcp", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var fileNameNoExt = Path.GetFileNameWithoutExtension(normalized);
        if (string.IsNullOrWhiteSpace(fileNameNoExt))
        {
            return false;
        }

        return string.Equals(fileNameNoExt, "mcp", StringComparison.OrdinalIgnoreCase) ||
               fileNameNoExt.StartsWith("mcp-", StringComparison.OrdinalIgnoreCase) ||
               fileNameNoExt.StartsWith("mcp_", StringComparison.OrdinalIgnoreCase) ||
               fileNameNoExt.StartsWith("mcp.", StringComparison.OrdinalIgnoreCase) ||
               fileNameNoExt.EndsWith("-mcp", StringComparison.OrdinalIgnoreCase) ||
               fileNameNoExt.EndsWith("_mcp", StringComparison.OrdinalIgnoreCase) ||
               fileNameNoExt.Equals("fastmcp", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ExtractMcpServerLabel(string? commandLine, string? imagePathName = null)
    {
        if (!string.IsNullOrWhiteSpace(commandLine))
        {
            var tokens = TokenizeArguments(commandLine).ToList();
            for (int i = 0; i < tokens.Count; i++)
            {
                var token = tokens[i];
                if (token.Contains("@modelcontextprotocol/server-", StringComparison.OrdinalIgnoreCase) ||
                    token.Contains(@"@modelcontextprotocol\server-", StringComparison.OrdinalIgnoreCase))
                {
                    int idx = token.IndexOf("server-", StringComparison.OrdinalIgnoreCase);
                    return token[(idx + "server-".Length)..].Trim();
                }

                if (token.Contains("mcp-server-", StringComparison.OrdinalIgnoreCase) ||
                    token.Contains("mcp_server_", StringComparison.OrdinalIgnoreCase))
                {
                    int idx = token.IndexOf("mcp-server-", StringComparison.OrdinalIgnoreCase);
                    int len = "mcp-server-".Length;
                    if (idx < 0)
                    {
                        idx = token.IndexOf("mcp_server_", StringComparison.OrdinalIgnoreCase);
                        len = "mcp_server_".Length;
                    }
                    var extracted = Path.GetFileNameWithoutExtension(token[(idx + len)..].Trim());
                    if (!string.IsNullOrWhiteSpace(extracted))
                    {
                        return extracted;
                    }
                }

                if (string.Equals(token, "--agent", StringComparison.OrdinalIgnoreCase) && i + 1 < tokens.Count)
                {
                    return tokens[i + 1].Trim();
                }
            }

            foreach (var token in tokens)
            {
                if (token.StartsWith('-') || token.Contains(":\\", StringComparison.Ordinal))
                {
                    continue;
                }

                var fileName = Path.GetFileName(token);
                if (IsMcpRunnerExecutable(fileName))
                {
                    continue;
                }

                if (token.Contains("AegisX.McpProxy", StringComparison.OrdinalIgnoreCase))
                {
                    return "aegisx-mcpproxy";
                }

                if (IsMcpPackageOrScriptToken(token) || token.Contains("mcp", StringComparison.OrdinalIgnoreCase))
                {
                    var label = Path.GetFileNameWithoutExtension(token);
                    if (!string.IsNullOrWhiteSpace(label))
                    {
                        return label;
                    }
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(imagePathName) &&
            imagePathName.Contains("AegisX.McpProxy", StringComparison.OrdinalIgnoreCase))
        {
            return "aegisx-mcpproxy";
        }

        return null;
    }

    private void ReconcileActiveAgentsLocked(
        DetectedAgentsSnapshotDto snapshot,
        IReadOnlyList<ProcessSample> processes,
        bool attachExitWatchers,
        out List<DetectedAgentDto> started,
        out List<DetectedAgentDto> updated,
        out List<AgentExitedEvent> exited)
    {
        started = [];
        updated = [];
        exited = [];

        var startTimeByPid = new Dictionary<int, DateTimeOffset>();
        foreach (var proc in processes)
        {
            startTimeByPid[proc.Pid] = proc.StartTimeUtc ?? DateTimeOffset.MinValue;
        }

        var nextByPid = new Dictionary<int, DetectedAgentDto>();
        foreach (var dto in snapshot.Agents)
        {
            nextByPid[dto.Pid] = dto;
        }

        foreach (var existing in _activeAgents.Values.ToArray())
        {
            if (!nextByPid.TryGetValue(existing.Pid, out var replacementDto) ||
                (startTimeByPid.TryGetValue(existing.Pid, out var newStart) &&
                 existing.StartTimeUtc != DateTimeOffset.MinValue &&
                 newStart != DateTimeOffset.MinValue &&
                 Math.Abs((newStart - existing.StartTimeUtc).TotalMilliseconds) > 50) ||
                !string.Equals(existing.Dto.Id, replacementDto.Id, StringComparison.Ordinal))
            {
                if (_activeAgents.TryRemove(existing.Pid, out var removed))
                {
                    DisposeExitMonitor(existing.Pid);
                    exited.Add(new AgentExitedEvent(removed.Pid, removed.Dto.Id, DateTimeOffset.UtcNow));
                }
            }
        }

        foreach (var dto in snapshot.Agents)
        {
            var startUtc = startTimeByPid.TryGetValue(dto.Pid, out var s) ? s : DateTimeOffset.MinValue;
            var sig = BuildAgentSignature(dto);

            if (_activeAgents.TryGetValue(dto.Pid, out var existing))
            {
                if (!string.Equals(existing.UpdateSignature, sig, StringComparison.Ordinal))
                {
                    var nextRecord = existing with
                    {
                        AgentName = dto.Name,
                        SourceType = dto.SourceType,
                        ProviderOrPort = dto.ProviderOrPort,
                        WorkingDirectory = dto.WorkingDirectory,
                        Dto = dto,
                        UpdateSignature = sig
                    };
                    _activeAgents[dto.Pid] = nextRecord;
                    updated.Add(dto);
                }
            }
            else
            {
                var record = new DetectedAgentRecord(
                    Pid: dto.Pid,
                    StartTimeUtc: startUtc,
                    AgentName: dto.Name,
                    ProcessName: dto.ProcessName,
                    SourceType: dto.SourceType,
                    ProviderOrPort: dto.ProviderOrPort,
                    WorkingDirectory: dto.WorkingDirectory,
                    Dto: dto,
                    UpdateSignature: sig);

                _activeAgents[dto.Pid] = record;
                started.Add(dto);

                if (attachExitWatchers && dto.Pid > 0)
                {
                    TryAttachProcessExitMonitor(dto.Pid, startUtc);
                }
            }
        }
    }

    internal void TryAttachProcessExitMonitor(int pid, DateTimeOffset startTimeUtc)
    {
        if (Volatile.Read(ref _disposed) != 0 || pid <= 0 || pid == Environment.ProcessId)
        {
            return;
        }

        if (_exitMonitors.TryGetValue(pid, out var existing))
        {
            if (existing.StartTimeUtc == startTimeUtc)
            {
                return;
            }

            DisposeExitMonitor(pid);
        }

        try
        {
            var proc = Process.GetProcessById(pid);
            proc.EnableRaisingEvents = true;

            var monitor = new TrackedProcessMonitor(pid, startTimeUtc, proc);
            if (!_exitMonitors.TryAdd(pid, monitor))
            {
                monitor.Dispose();
                return;
            }

            proc.Exited += (_, _) => HandleProcessExitedImmediately(pid, startTimeUtc);

            _ = WaitForProcessExitFallbackAsync(pid, startTimeUtc, proc, monitor.Token);

            if (proc.HasExited)
            {
                HandleProcessExitedImmediately(pid, startTimeUtc);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            HandleProcessExitedImmediately(pid, startTimeUtc);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to attach instant exit watcher for PID {Pid}.", pid);
        }
    }

    private async Task WaitForProcessExitFallbackAsync(
        int pid,
        DateTimeOffset startTimeUtc,
        Process proc,
        CancellationToken ct)
    {
        try
        {
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            HandleProcessExitedImmediately(pid, startTimeUtc);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            HandleProcessExitedImmediately(pid, startTimeUtc);
        }
        catch
        {
        }
    }

    private void HandleProcessExitedImmediately(int pid, DateTimeOffset expectedStartTimeUtc)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (!_activeAgents.TryGetValue(pid, out var current))
        {
            DisposeExitMonitor(pid);
            return;
        }

        if (expectedStartTimeUtc != DateTimeOffset.MinValue &&
            current.StartTimeUtc != DateTimeOffset.MinValue &&
            Math.Abs((current.StartTimeUtc - expectedStartTimeUtc).TotalMilliseconds) > 50)
        {
            return;
        }

        if (_activeAgents.TryRemove(new KeyValuePair<int, DetectedAgentRecord>(pid, current)))
        {
            _processGraph.EvictPid(pid);
            _suppressedNonAiPids.TryRemove(pid, out _);
            DisposeExitMonitor(pid);

            lock (_snapshotSync)
            {
                var remaining = _cachedSnapshot.Agents
                    .Where(a => a.Pid != pid)
                    .ToList();
                _cachedSnapshot = _cachedSnapshot with
                {
                    Agents = remaining,
                    ScannedAtUtc = DateTimeOffset.UtcNow
                };
            }

            var evt = new AgentExitedEvent(pid, current.Dto.Id, DateTimeOffset.UtcNow);
            try
            {
                AgentExited?.Invoke(evt);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Error dispatching instant AgentExited event for PID {Pid}.", pid);
            }
        }
    }

    public void EvictTerminatedAgent(int pid) =>
        HandleProcessExitedImmediately(pid, DateTimeOffset.MinValue);

    private void DisposeExitMonitor(int pid)
    {
        if (_exitMonitors.TryRemove(pid, out var monitor))
        {
            monitor.Dispose();
        }
    }

    private void EmitDeltaEvents(
        IReadOnlyList<DetectedAgentDto> started,
        IReadOnlyList<DetectedAgentDto> updated,
        IReadOnlyList<AgentExitedEvent> exited)
    {
        foreach (var evt in exited)
        {
            try { AgentExited?.Invoke(evt); } catch { }
        }

        foreach (var agent in updated)
        {
            try { AgentUpdated?.Invoke(agent); } catch { }
        }

        foreach (var agent in started)
        {
            try { AgentStarted?.Invoke(agent); } catch { }
        }
    }

    private static List<ProcessSample> CaptureManagedProcessesFallbackSafe()
    {
        var results = new List<ProcessSample>();
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                using (proc)
                {
                    try
                    {
                        var name = KernelProcessGraphService.NormalizeProcessName(proc.ProcessName);
                        if (KernelProcessGraphService.BrowserProcesses.Contains(name) ||
                            KernelProcessGraphService.ExcludedSystemProcesses.Contains(name))
                        {
                            continue;
                        }

                        results.Add(new ProcessSample(proc.Id, name, null, null));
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

        return results;
    }

    private async Task<IReadOnlyDictionary<IPAddress, string>> ResolveCloudRemoteHostsAsync(
        IReadOnlyList<TcpConnectionSample> tcpSamples,
        bool waitBrieflyForInitialBatch,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var result = new Dictionary<IPAddress, string>();
        var toResolve = new HashSet<IPAddress>();

        foreach (var sock in tcpSamples)
        {
            if ((sock.State != TcpTableReader.TcpStateEstablished &&
                 sock.State != TcpTableReader.TcpStateSynSent) ||
                IPAddress.IsLoopback(sock.RemoteAddress) ||
                sock.RemoteAddress.Equals(IPAddress.Any) ||
                sock.RemoteAddress.Equals(IPAddress.IPv6Any))
            {
                continue;
            }

            if (sock.RemotePort is not (443 or 8443) || _suppressedNonAiPids.ContainsKey(sock.Pid))
            {
                continue;
            }

            if (_dnsCache.TryGetValue(sock.RemoteAddress, out var cached) && cached.ExpiresUtc > now)
            {
                if (!string.IsNullOrWhiteSpace(cached.HostName))
                {
                    result[sock.RemoteAddress] = cached.HostName;
                }
            }
            else
            {
                toResolve.Add(sock.RemoteAddress);
            }
        }

        PruneDnsCache(now);

        if (toResolve.Count > 0)
        {
            var backgroundBatch = QueueBackgroundDnsLookups(toResolve.Take(16), result);
            if (waitBrieflyForInitialBatch && backgroundBatch.Count > 0)
            {
                try
                {
                    using var briefCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    briefCts.CancelAfter(InitialDnsWaitBudget);
                    await Task.WhenAll(backgroundBatch).WaitAsync(briefCts.Token).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }

        return result;
    }

    private List<Task> QueueBackgroundDnsLookups(IEnumerable<IPAddress> ips, Dictionary<IPAddress, string> syncResult)
    {
        var tasks = new List<Task>();

        foreach (var ip in ips)
        {
            if (!_inFlightDnsLookups.TryAdd(ip, 0))
            {
                continue;
            }

            tasks.Add(Task.Run(async () =>
            {
                try
                {
                    using var timeoutCts = new CancellationTokenSource(DnsLookupTimeout);
                    var entry = await Dns.GetHostEntryAsync(ip.ToString(), timeoutCts.Token).ConfigureAwait(false);
                    var host = entry.HostName;
                    SetDnsCacheEntry(ip, new CachedDnsEntry(host, DateTimeOffset.UtcNow.Add(DnsCacheTtl)));
                    if (!string.IsNullOrWhiteSpace(host))
                    {
                        lock (syncResult)
                        {
                            syncResult[ip] = host;
                        }
                    }
                }
                catch
                {
                    SetDnsCacheEntry(ip, new CachedDnsEntry(null, DateTimeOffset.UtcNow.AddMinutes(1)));
                }
                finally
                {
                    _inFlightDnsLookups.TryRemove(ip, out _);
                }
            }));
        }

        return tasks;
    }

    internal void SetDnsCacheEntryForTesting(IPAddress ip, string? host, DateTimeOffset expiresUtc) =>
        SetDnsCacheEntry(ip, new CachedDnsEntry(host, expiresUtc));

    internal int DnsCacheCountForTesting => _dnsCache.Count;

    internal void PruneDnsCache(DateTimeOffset now)
    {
        if (_dnsCache.IsEmpty)
        {
            return;
        }

        foreach (var kvp in _dnsCache)
        {
            if (kvp.Value.ExpiresUtc <= now)
            {
                _dnsCache.TryRemove(kvp.Key, out _);
            }
        }

        int overflow = _dnsCache.Count - MaxDnsCacheEntries;
        if (overflow > 0)
        {
            foreach (var victim in _dnsCache
                         .OrderBy(kvp => kvp.Value.ExpiresUtc)
                         .Take(overflow)
                         .Select(kvp => kvp.Key)
                         .ToArray())
            {
                _dnsCache.TryRemove(victim, out _);
            }
        }
    }

    private void SetDnsCacheEntry(IPAddress ip, CachedDnsEntry entry)
    {
        var now = DateTimeOffset.UtcNow;
        _dnsCache[ip] = entry;
        if (_dnsCache.Count > MaxDnsCacheEntries)
        {
            PruneDnsCache(now);
        }
    }

    private IReadOnlyList<ProjectWorkspace> GetRegisteredWorkspaces()
    {
        try
        {
            var snap = _ruleCache?.Current;
            if (snap is not null && !snap.IsTamperedDenyAll && snap.Version > 0)
            {
                return snap.Workspaces;
            }

            return _guardrailStore.LoadAllWorkspaces();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to read registered workspaces during agent discovery scan.");
            return Array.Empty<ProjectWorkspace>();
        }
    }

    internal static string? ClassifyCloudProviderHost(string? hostName)
    {
        if (string.IsNullOrWhiteSpace(hostName))
        {
            return null;
        }

        var clean = hostName.Trim().TrimEnd('.').ToLowerInvariant();
        if (clean.Contains("bedrock", StringComparison.Ordinal) &&
            clean.EndsWith(".amazonaws.com", StringComparison.Ordinal))
        {
            return "AWS Bedrock";
        }

        foreach (var (suffix, provider) in CloudAiApiDomains)
        {
            if (suffix.StartsWith('.'))
            {
                if (clean.EndsWith(suffix, StringComparison.Ordinal) ||
                    string.Equals(clean, suffix[1..], StringComparison.Ordinal))
                {
                    return provider;
                }
            }
            else if (string.Equals(clean, suffix, StringComparison.Ordinal) ||
                     clean.EndsWith($".{suffix}", StringComparison.Ordinal))
            {
                return provider;
            }
        }

        return null;
    }

    internal static string? ClassifyLocalModelPort(int port) =>
        DedicatedInferencePorts.TryGetValue(port, out var runtime)
            ? runtime
            : ConditionalInferencePorts.TryGetValue(port, out var c) ? c : null;

    internal static IReadOnlyList<string> ScanWorkspaceFootprint(string workspacePath)
    {
        if (string.IsNullOrWhiteSpace(workspacePath))
        {
            return Array.Empty<string>();
        }

        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (!Directory.Exists(workspacePath))
            {
                return Array.Empty<string>();
            }

            foreach (var marker in WorkspaceMarkerFilesOrDirs)
            {
                var candidate = Path.Combine(workspacePath, marker);
                try
                {
                    if (Directory.Exists(candidate) || File.Exists(candidate))
                    {
                        found.Add(marker);
                    }
                }
                catch
                {
                }
            }

            ScanManifestForAiSdks(Path.Combine(workspacePath, "package.json"), "package.json", found);
            ScanManifestForAiSdks(Path.Combine(workspacePath, "requirements.txt"), "requirements.txt", found);
            ScanManifestForAiSdks(Path.Combine(workspacePath, "pyproject.toml"), "pyproject.toml", found);
        }
        catch
        {
        }

        return found.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ScanManifestForAiSdks(string filePath, string label, HashSet<string> found)
    {
        try
        {
            if (!File.Exists(filePath))
            {
                return;
            }

            var info = new FileInfo(filePath);
            if (info.Length == 0 || info.Length > MaxManifestBytes)
            {
                return;
            }

            var text = File.ReadAllText(filePath, Encoding.UTF8);
            foreach (var indicator in AiSdkIndicators)
            {
                if (text.Contains(indicator, StringComparison.OrdinalIgnoreCase))
                {
                    found.Add($"{label}:{indicator.Trim('"')}");
                }
            }
        }
        catch
        {
        }
    }

    private static AgentRuntimeKind DetermineRuntimeKind(
        HashSet<string> cloudProviders,
        HashSet<string> localRuntimes,
        SortedSet<int> localPorts,
        bool isKnownLocalCli)
    {
        bool hasCloud = cloudProviders.Count > 0;
        if (hasCloud && (localPorts.Count > 0 || isKnownLocalCli))
        {
            return AgentRuntimeKind.Hybrid;
        }

        if (hasCloud)
        {
            return AgentRuntimeKind.Cloud;
        }

        _ = localRuntimes;
        return AgentRuntimeKind.Local;
    }

    private static AgentConfig? MatchConfiguredAgent(
        ProjectWorkspace? workspace,
        ActiveProxyRecord? proxy,
        string candidateName)
    {
        if (workspace is null)
        {
            return null;
        }

        if (proxy is not null)
        {
            var byProxy = workspace.Agents.FirstOrDefault(a => string.Equals(a.Id, proxy.AgentId, StringComparison.OrdinalIgnoreCase));
            if (byProxy is not null)
            {
                return byProxy;
            }
        }

        return workspace.Agents.FirstOrDefault(a =>
            a.Name.Contains(candidateName, StringComparison.OrdinalIgnoreCase) ||
            candidateName.Contains(a.ShortName, StringComparison.OrdinalIgnoreCase));
    }

    private static void AddSplitValues(string? commaSeparated, HashSet<string> destination)
    {
        if (string.IsNullOrWhiteSpace(commaSeparated))
        {
            return;
        }

        foreach (var part in commaSeparated.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            destination.Add(part);
        }
    }

    private static string BuildProviderOrPortLabel(
        string? primaryCloud,
        HashSet<string> localRuntimes,
        SortedSet<int> localPorts,
        string? knownDisplayName)
    {
        string? localPortLabel = null;
        if (localPorts.Count > 0)
        {
            var firstPort = localPorts.First();
            localPortLabel = DedicatedInferencePorts.TryGetValue(firstPort, out var ded)
                ? $"{ded} :{firstPort}"
                : ConditionalInferencePorts.TryGetValue(firstPort, out var cond)
                    ? $"{cond} :{firstPort}"
                    : $":{firstPort}";
        }

        if (!string.IsNullOrWhiteSpace(primaryCloud) && !string.IsNullOrWhiteSpace(localPortLabel))
        {
            return $"{primaryCloud} • {localPortLabel}";
        }

        if (!string.IsNullOrWhiteSpace(primaryCloud))
        {
            return primaryCloud;
        }

        if (!string.IsNullOrWhiteSpace(localPortLabel))
        {
            return localPortLabel;
        }

        if (!string.IsNullOrWhiteSpace(knownDisplayName))
        {
            return knownDisplayName;
        }

        return localRuntimes.Count > 0
            ? string.Join(", ", localRuntimes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            : string.Empty;
    }

    private static string BuildAgentSignature(DetectedAgentDto a) =>
        string.Join('|',
            a.Id,
            a.Pid,
            a.Name,
            a.SourceType,
            a.RuntimeKind,
            a.ProviderOrPort,
            a.IsGuarded,
            a.GuardedProxyId ?? string.Empty,
            a.MatchedWorkspaceId ?? string.Empty,
            a.MatchedWorkspaceName ?? string.Empty,
            a.MatchedAgentId ?? string.Empty,
            a.WorkingDirectory ?? string.Empty,
            a.ProjectName ?? string.Empty,
            a.ProjectPath ?? string.Empty,
            a.ActiveToolCount,
            a.AttachedMcpCount,
            a.AttachedMcpServers is null ? string.Empty : string.Join(',', a.AttachedMcpServers),
            a.AgentArchetype,
            a.HostAppName ?? string.Empty,
            a.InnerTaskAgent ?? string.Empty,
            a.ActiveTaskName ?? string.Empty,
            a.TerminalHost ?? string.Empty,
            a.ShellProcess ?? string.Empty,
            a.AttributionSource ?? string.Empty);

    private static bool IsExplicitGeminiCliInvocation(string? commandLine, string? imagePathName)
    {
        static bool IsExcludedGeminiReference(string value) =>
            value.Contains(@"\.gemini\", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("/.gemini/", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("antigravity", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("GEMINI_API_KEY", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(imagePathName) && !IsExcludedGeminiReference(imagePathName))
        {
            var exeName = Path.GetFileName(imagePathName.Trim().Trim('"'));
            if (exeName.Equals("gemini.exe", StringComparison.OrdinalIgnoreCase) ||
                exeName.Equals("gemini.cmd", StringComparison.OrdinalIgnoreCase) ||
                exeName.Equals("gemini.ps1", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        var tokens = TokenizeArguments(commandLine).ToList();
        bool expectingEntrypoint = true;

        for (int i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i].Trim();
            if (string.IsNullOrWhiteSpace(token))
            {
                continue;
            }

            if (token.StartsWith('-') || token.StartsWith('/'))
            {
                // Flags that immediately precede a command/package/script entrypoint:
                if (token.Equals("/c", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("/k", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-c", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-y", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("--yes", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-Command", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-File", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-NoProfile", StringComparison.OrdinalIgnoreCase))
                {
                    expectingEntrypoint = true;
                }
                else
                {
                    // Skip any separate value argument for non-entrypoint flags (--model gemini, --agent gemini, etc.).
                    if (!token.Contains('=') && i + 1 < tokens.Count && !tokens[i + 1].StartsWith('-') && !tokens[i + 1].StartsWith('/'))
                    {
                        i++;
                    }
                    expectingEntrypoint = false;
                }
                continue;
            }

            if (IsExcludedGeminiReference(token))
            {
                expectingEntrypoint = false;
                continue;
            }

            if (!expectingEntrypoint)
            {
                continue;
            }

            // Explicit launcher binaries keep entrypoint expectation alive for the following script/package token.
            var fileName = Path.GetFileName(token);
            if (fileName.Equals("node", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("node.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("nodejs", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("nodejs.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npx", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npx.cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npm.cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bun", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bun.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bunx", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("pwsh", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("powershell", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase))
            {
                expectingEntrypoint = true;
                continue;
            }

            if (fileName.Equals("gemini.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("gemini.cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("gemini.ps1", StringComparison.OrdinalIgnoreCase) ||
                token.Contains("@google/gemini-cli", StringComparison.OrdinalIgnoreCase) ||
                token.Contains(@"@google\gemini-cli", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("gemini-cli", StringComparison.OrdinalIgnoreCase) ||
                token.Contains("/gemini-cli/", StringComparison.OrdinalIgnoreCase) ||
                token.Contains(@"\gemini-cli\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            expectingEntrypoint = false;
        }

        return false;
    }

    private static bool HasCliEntrypointToken(string? commandLine, string? imagePathName, string targetName)
    {
        if (!string.IsNullOrWhiteSpace(imagePathName) &&
            !PathContainsHiddenDotDirectory(imagePathName) &&
            string.Equals(KernelProcessGraphService.NormalizeProcessName(imagePathName), targetName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        var tokens = TokenizeArguments(commandLine).ToList();
        bool expectingEntrypoint = true;

        for (int i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i].Trim();
            if (string.IsNullOrWhiteSpace(token))
            {
                continue;
            }

            if (token.StartsWith('-') || token.StartsWith('/'))
            {
                if (token.Equals("/c", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("/k", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-c", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-m", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-y", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("--yes", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-Command", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-File", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("-NoProfile", StringComparison.OrdinalIgnoreCase))
                {
                    expectingEntrypoint = true;
                }
                else
                {
                    if (!token.Contains('=') && i + 1 < tokens.Count && !tokens[i + 1].StartsWith('-') && !tokens[i + 1].StartsWith('/'))
                    {
                        i++;
                    }
                    expectingEntrypoint = false;
                }
                continue;
            }

            if (!expectingEntrypoint)
            {
                continue;
            }

            if (PathContainsHiddenDotDirectory(token))
            {
                expectingEntrypoint = false;
                continue;
            }

            var fileName = Path.GetFileName(token);
            if (fileName.Equals("node", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("node.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("nodejs", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("nodejs.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npx", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npx.cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("npm.cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bun", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bun.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bunx", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("uv", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("uv.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("uvx", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("uvx.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("pipx", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("python", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("python.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("python3", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("python3.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("pythonw", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("cmd", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("pwsh", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("powershell", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("bash", StringComparison.OrdinalIgnoreCase) ||
                fileName.Equals("sh", StringComparison.OrdinalIgnoreCase) ||
                (i > 0 && string.Equals(fileName, "run", StringComparison.OrdinalIgnoreCase) &&
                 (string.Equals(Path.GetFileNameWithoutExtension(tokens[i - 1]), "uv", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(Path.GetFileNameWithoutExtension(tokens[i - 1]), "pipx", StringComparison.OrdinalIgnoreCase))))
            {
                expectingEntrypoint = true;
                continue;
            }

            if (string.Equals(token, targetName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            bool hasPathSep = token.Contains('\\') || token.Contains('/');
            var ext = Path.GetExtension(token);
            bool hasExecExt = ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".js", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".mjs", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".cjs", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".py", StringComparison.OrdinalIgnoreCase);

            if ((i == 0 || hasExecExt || !hasPathSep) &&
                string.Equals(Path.GetFileNameWithoutExtension(token), targetName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            expectingEntrypoint = false;
        }

        return false;
    }

    private static bool ContainsWordToken(string text, string token)
    {
        int idx = 0;
        while ((idx = text.IndexOf(token, idx, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            bool leftOk = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
            int end = idx + token.Length;
            bool rightOk = end >= text.Length || !char.IsLetterOrDigit(text[end]);
            if (leftOk && rightOk)
            {
                return true;
            }
            idx += token.Length;
        }
        return false;
    }

    private static IEnumerable<string> TokenizeArguments(string commandLine)
    {
        var current = new StringBuilder();
        bool inQuotes = false;

        foreach (char ch in commandLine)
        {
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (char.IsWhiteSpace(ch) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    yield return current.ToString();
                    current.Clear();
                }
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0)
        {
            yield return current.ToString();
        }
    }

    private static string? TruncateCommandLine(string? cmdLine)
    {
        if (string.IsNullOrWhiteSpace(cmdLine))
        {
            return null;
        }

        var trimmed = cmdLine.Trim();
        return trimmed.Length <= 260 ? trimmed : trimmed[..257] + "...";
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (var pid in _exitMonitors.Keys)
        {
            DisposeExitMonitor(pid);
        }

        if (_ownsTaskTracker)
        {
            _taskTracker.Dispose();
        }

        _scanGate.Dispose();
    }
}
