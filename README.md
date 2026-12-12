# AegisX

AegisX is a local Windows developer security console that monitors AI coding agents in real time and enforces fail-closed workspace guardrails over Named Pipe IPC, MCP stdio interception, and pre-tool-use hooks.

## Key Features

- **Real-Time Agent Discovery:** Detects running `Agentic IDE`, `Agentic App`, and `Agentic CLI` processes via Windows PEB, command-line, open-handle, and TCP attribution, folding child wrappers and MCP servers into clean agent sessions.
- **Attach Guard & Basic Rules:** Per-workspace master guard toggle plus fast Allow/Block read guardrails (`read_file`, `list_directory`, `search_file`) synchronized cleanly across `.agent-rules/`.
- **Per-Agent & Pre-Execution Controls:** Tool permissions, path jail rules, shell command checks, CLI execution modes (`Allow`, `Ask User`, `Block`) with interactive Windows Toast notifications, and tool interception via `AegisX.McpProxy` and `AegisX.HookBridge`.
- **Tamper-Protected Guardrail Storage:** DPAPI + AES-GCM/HMAC-protected policy snapshots with fail-closed fallback, `FrozenDictionary` hot-path evaluation, and asynchronous SQLite WAL audit logging stored under `%LOCALAPPDATA%\AegisX`.
- **System Tray, Startup & Adaptive UI:** Single-instance WinUI 3 tray icon (`Shell_NotifyIconW`) with pre-warmed `TrayMenuWindow`, headless `--startup` sign-in protection synced with Task Manager, coordinated full shutdown, grouped `SettingsCard` controls, Light/Dark/System themes, and optional Windows `DesktopAcrylicBackdrop` transparency.

## Architecture

| Component | Target | Responsibility |
| --- | --- | --- |
| `AegisX` (Root WinUI 3 App) | `net8.0-windows10.0.22621.0` | Desktop security console (Dashboard, Agent Monitor, Projects & Rules, Settings) and Windows Toast approvals |
| `AegisX.Core` | `net8.0` | Shared domain models, `PolicyEngine`, `ToolActionMapper`, and DPAPI/HMAC `SecureGuardrailStore` |
| `AegisX.Proxy` | `net8.0` | Windows Job Object process containment (`JobObjectHost`) |
| `backend/AegisX.Daemon` | `net8.0-windows` | Local security service hosting User-SID ACL Named Pipe IPC (`\\.\pipe\aegisx-mcp`), PEB discovery, policy evaluation, CLI guard, and SQLite telemetry |
| `backend/AegisX.McpProxy` | `net8.0-windows` | Fail-closed MCP stdio proxy intercepting downstream MCP tool calls and inspecting suspicious/rug-pull descriptors |
| `backend/AegisX.HookBridge` | `net8.0-windows` | Lightweight pre-invocation and pre-tool-use hook bridge for AI CLI and IDE agents |
| `backend/AegisX.LaunchShim` | `net8.0-windows` | Flicker-free `S-1-5-12` restricted-token launcher shim enforcing kernel NTFS workspace isolation for AI CLIs |
| `backend/AegisX.Backend.Tests` | `net8.0-windows` | xUnit security, policy, IPC, pre-execution, OS guard, and MCP proxy test suite |

## Project Structure

```text
AegisX/
├── AegisX.sln                              # WinUI 3 desktop solution
├── AegisX.csproj                           # WinUI 3 desktop app project (x64 / ARM64)
├── App.xaml / App.xaml.cs                  # Application entry point, theme resources, toast activation
├── MainWindow.xaml / MainWindow.xaml.cs    # Navigation shell, custom title bar, global InfoBar & back navigation
├── app.manifest                            # Windows application manifest
├── aegis-logo.ico                          # Desktop & toast notification icon
├── AGENTS.md                               # Agent engineering & Graphify workspace rules
├── INSTALL.md                              # .NET 8 / Windows App SDK setup & troubleshooting guide
├── README.md                               # Project documentation
├── .gitignore                              # Git ignore rules for build outputs, caches, and logs
├── .graphifyignore                         # Graphify AST extraction exclusions
│
├── Views/                                  # WinUI 3 pages and dialogs
│   ├── DashboardPage.xaml(.cs)             # Workspace overview, guard toggles, recent events
│   ├── AgentMonitorPage.xaml(.cs)          # Live PEB-detected agents, CLI execution mode, live telemetry
│   ├── ProjectsRulesPage.xaml(.cs)         # Two-border project browser, Basic Rules, per-agent rule editor
│   ├── SettingsPage.xaml(.cs)              # Responsive SettingsCard UI (theme, transparency, startup, CLI guard, pipe)
│   ├── TrayMenuWindow.xaml(.cs)            # Pre-warmed borderless WinUI 3 system tray popup menu
│   ├── RegisterFolderDialog.xaml(.cs)      # Workspace registration modal dialog
│   └── ApprovalDialog.xaml(.cs)            # Interactive tool-call approval prompt dialog
│
├── ViewModels/
│   └── MainViewModel.cs                    # MVVM state management, serialized mutation queue, snapshot sync
│
├── Services/                               # Desktop client services
│   ├── AegisClientLogger.cs                # Local client file logger (%LOCALAPPDATA%\AegisX\logs)
│   ├── AegisPipeClient.cs                  # Persistent Named Pipe NDJSON IPC client
│   ├── DaemonLifecycleService.cs           # Auto-start, single-session lifecycle & coordinated daemon teardown
│   ├── FutureAccessService.cs              # StorageApplicationPermissions future-access token helper
│   ├── StartupRegistrationService.cs       # HKCU Run & StartupApproved two-way Task Manager startup sync
│   ├── TrayIconService.cs                  # Win32 Shell_NotifyIconW tray host routing clicks to WinUI 3
│   └── WindowsNotificationService.cs       # Unpackaged AppNotificationManager toast handler (Allow / Block)
│
├── Helpers/
│   ├── DpiScalingHelper.cs                 # Display DPI helper
│   └── IBackNavigationHandler.cs           # Page-level back navigation contract (XButton1 / Alt+Left)
│
├── Converters/
│   └── AegisConverters.cs                  # XAML value & visibility converters
│
├── Styles/
│   └── AegisTokens.xaml                    # Light/Dark design tokens, brushes, typography, button styles
│
├── AegisX.Core/                            # Shared domain models & policy core (net8.0)
│   ├── AegisX.Core.csproj
│   ├── AegisModels.cs                      # Workspaces, agents, rules, telemetry, detected-agent models
│   ├── ObservableObject.cs                 # Base INotifyPropertyChanged implementation
│   ├── PolicyEngine.cs                     # Tool permissions, path jail, and shell regex evaluator
│   ├── SecureGuardrailStore.cs             # DPAPI + AES-GCM / HMAC-SHA256 tamper-protected rule vault
│   └── ToolActionMapper.cs                 # Canonical tool names, Basic Rules, and shell read/list/search mapping
│
├── AegisX.Proxy/                           # Windows Job Object containment helper (net8.0)
│   ├── AegisX.Proxy.csproj
│   ├── JobObjectHost.cs                    # Win32 Job Object kill-on-close process wrapper
│   ├── Program.cs                          # Containment launcher entrypoint
│   └── ProxyOptions.cs                     # Proxy process options
│
├── backend/                                # Local security backend solution (net8.0-windows)
│   ├── AegisX.Backend.sln                  # Backend & test solution
│   ├── Directory.Build.props               # Shared backend MSBuild properties
│   ├── Directory.Packages.props            # Central NuGet package version management
│   ├── BACKEND_ARCHITECTURE.md             # IPC transport & daemon architecture spec
│   ├── AGENT_HANDOFF.md                    # Backend subsystem wiring notes
│   ├── README.md                           # Backend-specific overview
│   ├── .env.example                        # Environment configuration template
│   ├── config/
│   │   ├── mcp-client.example.json         # Example MCP proxy client configuration
│   │   └── schema.sql                      # Embedded SQLite WAL schema
│   │
│   ├── AegisX.Daemon/                      # Local security daemon & IPC server
│   │   ├── AegisX.Daemon.csproj
│   │   ├── Program.cs                      # Host builder & DI wiring
│   │   ├── appsettings.json                # Default daemon settings
│   │   ├── appsettings.Development.json    # Development overrides
│   │   ├── Properties/launchSettings.json
│   │   ├── Configuration/
│   │   │   ├── AegisEnvironmentConfiguration.cs
│   │   │   ├── AegisOptions.cs
│   │   │   └── AegisOptionsValidator.cs
│   │   ├── Contracts/
│   │   │   ├── IpcWireContracts.cs         # Request/response/event DTOs & message constants
│   │   │   ├── IRepositoryInterfaces.cs    # Persistence & audit repository abstractions
│   │   │   ├── IServiceInterfaces.cs       # Policy, discovery, guard, shim, proxy abstractions
│   │   │   ├── NdjsonPipeStream.cs         # Line-delimited JSON Named Pipe framing
│   │   │   └── PipeEndpointHelper.cs       # User-SID scoped pipe name resolver
│   │   ├── Data/
│   │   │   ├── ActiveProxyRepository.cs
│   │   │   ├── SchemaBootstrapper.cs
│   │   │   ├── SessionApprovalRepository.cs
│   │   │   ├── SqliteConnectionFactory.cs
│   │   │   ├── TelemetryAuditChannel.cs    # Bounded Channel<T> audit buffer
│   │   │   ├── TelemetryRepository.cs
│   │   │   ├── WorkspaceBoundaryRepository.cs
│   │   │   └── WorkspaceGuardrailStore.cs
│   │   ├── Infrastructure/
│   │   │   ├── DaemonHealthCheck.cs
│   │   │   ├── InfrastructureServiceCollectionExtensions.cs
│   │   │   ├── PipeSecurityFactory.cs      # User-SID & LocalSystem Named Pipe ACL enforcement
│   │   │   └── UserSingleInstanceMutex.cs
│   │   ├── Ipc/
│   │   │   ├── IpcEventBroadcaster.cs      # Real-time push notifications to connected UI clients
│   │   │   └── IpcRequestRouter.cs         # Named Pipe request dispatch
│   │   ├── Native/
│   │   │   ├── ModuleInspector.cs          # Loaded DLL / runtime framework inspection
│   │   │   ├── NtProcessReader.cs          # 64-bit / WoW64 PEB command-line & CWD reader
│   │   │   ├── OpenDirectoryHandleReader.cs # Open file/directory handle attribution
│   │   │   ├── PeSubsystemReader.cs        # PE CUI/GUI subsystem classifier
│   │   │   ├── ProcessControlNative.cs     # Suspend/resume/terminate & terminal warning helpers
│   │   │   ├── ProcessTokenNative.cs       # Restricted-token (`S-1-5-12`) SID inspection
│   │   │   └── TcpTableReader.cs           # Active AI API endpoint correlation
│   │   ├── Services/
│   │   │   ├── AgentDiscoveryService.cs    # Multi-signal AI agent discovery & wrapper/MCP folding
│   │   │   ├── AgentShimService.cs         # Installs & syncs `%LOCALAPPDATA%\AegisX\shims` + PATH
│   │   │   ├── ApprovalQueueService.cs     # Pending Ask-mode prompt queue & timeout coordinator
│   │   │   ├── CliExecutionGuardService.cs # Global Block Agents (`Allow` / `Ask User` / `Block`)
│   │   │   ├── DesktopAppLauncher.cs       # Launches or focuses AegisX desktop console helper
│   │   │   ├── DesktopAppTaskTracker.cs    # Desktop agent activity attribution
│   │   │   ├── HardenedPolicyEvaluator.cs  # Canonical path + FrozenDictionary rule evaluator
│   │   │   ├── KernelProcessGraphService.cs # Process tree, 60s exit tombstones, subtree containment
│   │   │   ├── McpConfigWrapperService.cs  # Wraps/restores workspace MCP config files
│   │   │   ├── NtfsAgentGuardService.cs    # Reversible `S-1-5-12` NTFS ACE workspace guard
│   │   │   ├── PolicyEvaluationService.cs  # Tool & hook evaluation orchestrator
│   │   │   ├── ProjectAttributionEngine.cs # Multi-tier workspace attribution with dot-folder filtering
│   │   │   ├── ProxyLifecycleService.cs    # Active proxy session tracking & restart/kill
│   │   │   ├── RuleSnapshotCache.cs        # Volatile immutable FrozenDictionary rule snapshot
│   │   │   ├── StartupRegistrationService.cs # Daemon startup helper
│   │   │   ├── TelemetryMapper.cs
│   │   │   ├── TelemetryQueryService.cs
│   │   │   ├── WorkspaceClassFolderSyncService.cs # `.agent-rules/`, hook files & `AGENTS.md` sync
│   │   │   └── WorkspacePolicyService.cs   # Workspace CRUD, Attach Guard & Basic Rules mutations
│   │   └── Workers/
│   │       ├── AgentDiscoveryWorker.cs     # Background discovery scan loop
│   │       ├── NamedPipeIpcServerWorker.cs # Multi-client Named Pipe ACL server
│   │       ├── ProjectFolderGuardWorker.cs # Tamper watcher, child-shell monitor & OS guard sync
│   │       ├── ProxyHeartbeatMonitorWorker.cs
│   │       ├── TelemetryAuditWriterWorker.cs # Micro-batched SQLite telemetry writer
│   │       └── TrayIconWorker.cs           # Optional legacy WinForms tray worker (disabled by default in DI)
│   │
│   ├── AegisX.McpProxy/                    # Fail-closed MCP stdio proxy CLI
│   │   ├── AegisX.McpProxy.csproj
│   │   ├── Program.cs
│   │   ├── appsettings.json
│   │   ├── Cli/CliArgumentParser.cs
│   │   ├── Configuration/McpProxyOptions.cs
│   │   ├── Interception/
│   │   │   ├── McpStdioInterceptor.cs      # JSON-RPC tools/list & tools/call interceptor
│   │   │   └── SusToolAndRugPullInspector.cs # Suspicious tool & rug-pull detector
│   │   ├── Ipc/
│   │   │   ├── DaemonPipeClient.cs
│   │   │   └── IDaemonIpcClient.cs
│   │   ├── Process/
│   │   │   ├── DownstreamProcessHost.cs
│   │   │   └── IDownstreamTransport.cs
│   │   └── Transport/
│   │       ├── ProxyDiagnosticLogger.cs
│   │       └── SynchronizedLineWriter.cs
│   │
│   ├── AegisX.HookBridge/                  # Pre-Invocation & Pre-Tool-Use hook CLI
│   │   ├── AegisX.HookBridge.csproj
│   │   ├── Program.cs
│   │   ├── HookDaemonClient.cs             # Persistent/fast daemon evaluation client
│   │   └── HookPayloadParser.cs            # Agent-specific hook payload parser & verdict formatter
│   │
│   ├── AegisX.LaunchShim/                  # Flicker-free S-1-5-12 restricted-token launcher
│   │   ├── AegisX.LaunchShim.csproj
│   │   ├── Program.cs
│   │   └── RestrictedTokenRunner.cs        # `CreateRestrictedToken` + direct npm/CLI runner
│   │
│   └── AegisX.Backend.Tests/               # xUnit automated test suite (182 tests)
│       ├── AegisX.Backend.Tests.csproj
│       ├── HardenedPolicyAndDaemonTests.cs
│       ├── InfrastructureAndDataTests.cs
│       ├── McpProxyAndEndToEndTests.cs
│       ├── OsLevelFolderGuardTests.cs
│       ├── Phase3ControlPlaneTests.cs
│       ├── Phase4McpProxySecurityTests.cs
│       ├── PreExecutionEnforcementTests.cs
│       └── TestSupport.cs
│
├── .agents/                                # Repo-local multi-agent & Graphify rules/skills
│   ├── AGENTS.md
│   ├── agents/                             # Agent role ownership specifications
│   ├── rules/graphify.md
│   ├── skills/graphify/                    # Local Graphify skill & reference docs
│   └── workflows/graphify.md
│
└── graphify-out/                           # Pre-built repo knowledge graph (no API keys required)
    ├── GRAPH_REPORT.md
    ├── graph.json
    ├── labels.json
    ├── .graphify_labels.json
    ├── .graphify_root
    └── manifest.json
```

## Prerequisites

- Windows 10/11 (`x64` or `ARM64`)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) with Windows App SDK / WinUI 3 workload

New to `.NET` or hitting setup errors? See the step-by-step [Installation Guide](INSTALL.md) and [Install Troubleshooting & Debugging](INSTALL.md#troubleshooting-and-debugging).

## Quick Start (Build, Test & Run)

1. **Build the backend solution first** (required so `AegisX.Daemon.exe` and `AegisX.HookBridge.exe` are built before the UI launches):
   ```powershell
   dotnet build backend/AegisX.Backend.sln
   ```

2. **Build the WinUI 3 desktop console:**
   ```powershell
   dotnet build AegisX.sln -p:Platform=x64 -c Debug
   ```

3. **Run the app:**
   - **Recommended (auto-starts `AegisX.Daemon` automatically):**
     ```powershell
     .\bin\x64\Debug\net8.0-windows10.0.22621.0\AegisX.exe
     ```
     Or launch `AegisX.sln` in Visual Studio (`x64` / `Debug`) with `F5`, or run via CLI:
     ```powershell
     dotnet run --project AegisX.csproj -p:Platform=x64 -c Debug
     ```
     `DaemonLifecycleService` automatically locates and starts the freshest `AegisX.Daemon.exe` over `\\.\pipe\aegisx-mcp`. Closing the window (`X`) minimizes to the system tray; double-click the tray icon to restore, or right-click and choose **Exit AegisX** to stop both the desktop console and `AegisX.Daemon` cleanly. Use `--startup` to launch headlessly into the system tray.

   - **Optional (run `AegisX.Daemon` with live console logs in a separate terminal):**
     ```powershell
     dotnet run --project backend/AegisX.Daemon -- --console-log
     ```
     Then launch `AegisX.exe`; the desktop console detects and attaches to the running daemon instance.

4. **Run backend security & integration tests (optional):**
   ```powershell
   dotnet test backend/AegisX.Backend.sln
   ```

5. **Configure MCP clients (optional):**
   See [mcp-client.example.json](backend/config/mcp-client.example.json) and [BACKEND_ARCHITECTURE.md](backend/BACKEND_ARCHITECTURE.md) for wrapping downstream MCP servers with `AegisX.McpProxy.exe`.

Runtime state (encrypted guardrail vault, SQLite telemetry database, and logs) is stored per user under `%LOCALAPPDATA%\AegisX`.
