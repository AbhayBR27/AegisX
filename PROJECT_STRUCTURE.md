# AegisX Project Structure

```text
AegisX/
├── AegisX.sln                                      # WinUI 3 desktop solution
├── AegisX.csproj                                   # WinUI 3 desktop app project (x64 / ARM64)
├── App.xaml / App.xaml.cs                          # Application entry point, theme resources, tray & toast lifecycle
├── MainWindow.xaml / MainWindow.xaml.cs            # Navigation shell, solid custom title bar, global InfoBar & back navigation
├── app.manifest                                    # Windows application manifest
├── aegis-logo.ico                                  # Desktop, tray & toast notification icon
├── AGENTS.md                                       # Agent engineering & Graphify workspace rules
├── INSTALL.md                                      # .NET 8 / Windows App SDK setup & troubleshooting guide
├── PROJECT_STRUCTURE.md                            # Complete repository file layout
├── README.md                                       # Project overview & quick-start guide
├── .gitignore                                      # Git ignore rules for build outputs, caches, and logs
├── .graphifyignore                                 # Graphify AST extraction exclusions
│
├── Controls/                                       # Custom zero-dependency WinUI 3 controls
│   └── SettingsCard.cs                             # Native SettingsCard control with Right / Left / Vertical layouts
│
├── Views/                                          # WinUI 3 pages, dialogs & tray popup
│   ├── DashboardPage.xaml(.cs)                     # Workspace overview, guard toggles, recent events
│   ├── AgentMonitorPage.xaml(.cs)                  # Live PEB-detected agents, CLI execution mode, live telemetry
│   ├── ProjectsRulesPage.xaml(.cs)                 # Two-border project browser, Basic Rules, per-agent rule editor
│   ├── SettingsPage.xaml(.cs)                      # Responsive SettingsCard UI (theme, startup, CLI guard, pipe)
│   ├── TrayMenuWindow.xaml(.cs)                    # Pre-warmed borderless WinUI 3 tray menu with Block Agents dropdown
│   ├── RegisterFolderDialog.xaml(.cs)              # Workspace registration modal dialog
│   └── ApprovalDialog.xaml(.cs)                    # Interactive tool-call approval prompt dialog
│
├── ViewModels/
│   └── MainViewModel.cs                            # MVVM state management, serialized mutation queue, snapshot sync
│
├── Services/                                       # Desktop client services
│   ├── AegisClientLogger.cs                        # Local client file logger (%LOCALAPPDATA%\AegisX\logs)
│   ├── AegisPipeClient.cs                          # Persistent Named Pipe NDJSON IPC client
│   ├── DaemonLifecycleService.cs                   # Auto-start, single-session lifecycle & coordinated daemon teardown
│   ├── FutureAccessService.cs                      # StorageApplicationPermissions future-access token helper
│   ├── StartupRegistrationService.cs               # HKCU Run & StartupApproved two-way Task Manager startup sync
│   ├── TrayIconService.cs                          # Win32 Shell_NotifyIconW tray host routing clicks to WinUI 3
│   └── WindowsNotificationService.cs               # Unpackaged AppNotificationManager / WinRT toast handler (Allow / Block)
│
├── Helpers/
│   ├── DpiScalingHelper.cs                         # Display DPI scaling helper
│   └── IBackNavigationHandler.cs                   # Page-level back navigation contract (XButton1 / Alt+Left)
│
├── Converters/
│   └── AegisConverters.cs                          # XAML value & visibility converters
│
├── Styles/
│   └── AegisTokens.xaml                            # Light/Dark solid design tokens, brushes, typography & SettingsCard styles
│
├── AegisX.Core/                                    # Shared domain models & policy core (net8.0)
│   ├── AegisX.Core.csproj
│   ├── AegisModels.cs                              # Workspaces, agents, rules, telemetry, detected-agent models
│   ├── ObservableObject.cs                         # Base INotifyPropertyChanged implementation
│   ├── PolicyEngine.cs                             # Tool permissions, path jail, and shell regex evaluator
│   ├── SecureGuardrailStore.cs                     # DPAPI + AES-GCM / HMAC-SHA256 tamper-protected rule vault
│   └── ToolActionMapper.cs                         # Canonical tool names, Basic Rules, and shell read/list/search mapping
│
├── AegisX.Proxy/                                   # Windows Job Object containment helper (net8.0)
│   ├── AegisX.Proxy.csproj
│   ├── JobObjectHost.cs                            # Win32 Job Object kill-on-close process wrapper
│   ├── Program.cs                                  # Containment launcher entrypoint
│   └── ProxyOptions.cs                             # Proxy process options
│
├── backend/                                        # Local security backend solution (net8.0-windows)
│   ├── AegisX.Backend.sln                          # Backend & test solution
│   ├── Directory.Build.props                       # Shared backend MSBuild properties
│   ├── Directory.Packages.props                    # Central NuGet package version management
│   ├── BACKEND_ARCHITECTURE.md                     # IPC transport & daemon architecture spec
│   ├── AGENT_HANDOFF.md                            # Backend subsystem wiring notes
│   ├── README.md                                   # Backend-specific overview
│   ├── .env.example                                # Environment configuration template
│   ├── config/
│   │   ├── mcp-client.example.json                 # Example MCP proxy client configuration
│   │   └── schema.sql                              # Embedded SQLite WAL schema
│   │
│   ├── AegisX.Daemon/                              # Local security daemon & IPC server
│   │   ├── AegisX.Daemon.csproj
│   │   ├── Program.cs                              # Host builder & DI wiring
│   │   ├── appsettings.json                        # Default daemon settings
│   │   ├── appsettings.Development.json            # Development overrides
│   │   ├── Properties/launchSettings.json
│   │   ├── Configuration/
│   │   │   ├── AegisEnvironmentConfiguration.cs
│   │   │   ├── AegisOptions.cs
│   │   │   └── AegisOptionsValidator.cs
│   │   ├── Contracts/
│   │   │   ├── IpcWireContracts.cs                 # Request/response/event DTOs & message constants
│   │   │   ├── IRepositoryInterfaces.cs            # Persistence & audit repository abstractions
│   │   │   ├── IServiceInterfaces.cs               # Policy, discovery, guard, shim, proxy abstractions
│   │   │   ├── NdjsonPipeStream.cs                 # Line-delimited JSON Named Pipe framing
│   │   │   └── PipeEndpointHelper.cs               # User-SID scoped pipe name resolver
│   │   ├── Data/
│   │   │   ├── ActiveProxyRepository.cs
│   │   │   ├── SchemaBootstrapper.cs
│   │   │   ├── SessionApprovalRepository.cs
│   │   │   ├── SqliteConnectionFactory.cs
│   │   │   ├── TelemetryAuditChannel.cs            # Bounded Channel<T> audit buffer
│   │   │   ├── TelemetryRepository.cs
│   │   │   ├── WorkspaceBoundaryRepository.cs
│   │   │   └── WorkspaceGuardrailStore.cs
│   │   ├── Infrastructure/
│   │   │   ├── DaemonHealthCheck.cs
│   │   │   ├── InfrastructureServiceCollectionExtensions.cs
│   │   │   ├── PipeSecurityFactory.cs              # User-SID & LocalSystem Named Pipe ACL enforcement
│   │   │   └── UserSingleInstanceMutex.cs
│   │   ├── Ipc/
│   │   │   ├── IpcEventBroadcaster.cs              # Real-time push notifications to connected UI clients
│   │   │   └── IpcRequestRouter.cs                 # Named Pipe request dispatch
│   │   ├── Native/
│   │   │   ├── ModuleInspector.cs                  # Loaded DLL / runtime framework inspection
│   │   │   ├── NtProcessReader.cs                  # 64-bit / WoW64 PEB command-line & CWD reader
│   │   │   ├── OpenDirectoryHandleReader.cs        # Open file/directory handle attribution
│   │   │   ├── PeSubsystemReader.cs                # PE CUI/GUI subsystem classifier
│   │   │   ├── ProcessControlNative.cs             # Suspend/resume/terminate & terminal warning helpers
│   │   │   ├── ProcessTokenNative.cs               # Restricted-token (`S-1-5-12`) SID inspection
│   │   │   └── TcpTableReader.cs                   # Active AI API endpoint correlation
│   │   ├── Services/
│   │   │   ├── AgentDiscoveryService.cs            # Multi-signal AI agent discovery & wrapper/MCP folding
│   │   │   ├── AgentShimService.cs                 # Installs & syncs `%LOCALAPPDATA%\AegisX\shims` + PATH
│   │   │   ├── ApprovalQueueService.cs             # Pending Ask-mode prompt queue & timeout coordinator
│   │   │   ├── CliExecutionGuardService.cs         # Global Block Agents (`Allow` / `Ask User` / `Block`)
│   │   │   ├── DesktopAppLauncher.cs               # Launches or focuses AegisX desktop console helper
│   │   │   ├── DesktopAppTaskTracker.cs            # Desktop agent activity attribution
│   │   │   ├── HardenedPolicyEvaluator.cs          # Canonical path + FrozenDictionary rule evaluator
│   │   │   ├── KernelProcessGraphService.cs        # Process tree, 60s exit tombstones, subtree containment
│   │   │   ├── McpConfigWrapperService.cs          # Wraps/restores workspace MCP config files
│   │   │   ├── NtfsAgentGuardService.cs            # Reversible `S-1-5-12` NTFS ACE workspace guard
│   │   │   ├── PolicyEvaluationService.cs          # Tool & hook evaluation orchestrator
│   │   │   ├── ProjectAttributionEngine.cs         # Multi-tier workspace attribution with dot-folder filtering
│   │   │   ├── ProxyLifecycleService.cs            # Active proxy session tracking & restart/kill
│   │   │   ├── RuleSnapshotCache.cs                # Volatile immutable FrozenDictionary rule snapshot
│   │   │   ├── StartupRegistrationService.cs       # Daemon startup helper
│   │   │   ├── TelemetryMapper.cs
│   │   │   ├── TelemetryQueryService.cs
│   │   │   ├── WorkspaceClassFolderSyncService.cs  # `.agent-rules/`, hook files & `AGENTS.md` sync
│   │   │   └── WorkspacePolicyService.cs           # Workspace CRUD, Attach Guard & Basic Rules mutations
│   │   └── Workers/
│   │       ├── AgentDiscoveryWorker.cs             # Background discovery scan loop
│   │       ├── NamedPipeIpcServerWorker.cs         # Multi-client Named Pipe ACL server
│   │       ├── ProjectFolderGuardWorker.cs         # Tamper watcher, child-shell monitor & OS guard sync
│   │       ├── ProxyHeartbeatMonitorWorker.cs
│   │       ├── TelemetryAuditWriterWorker.cs       # Micro-batched SQLite telemetry writer
│   │       └── TrayIconWorker.cs                   # Optional legacy WinForms tray worker (disabled by default in DI)
│   │
│   ├── AegisX.McpProxy/                            # Fail-closed MCP stdio proxy CLI
│   │   ├── AegisX.McpProxy.csproj
│   │   ├── Program.cs
│   │   ├── appsettings.json
│   │   ├── Cli/CliArgumentParser.cs
│   │   ├── Configuration/McpProxyOptions.cs
│   │   ├── Interception/
│   │   │   ├── McpStdioInterceptor.cs              # JSON-RPC tools/list & tools/call interceptor
│   │   │   └── SusToolAndRugPullInspector.cs       # Suspicious tool & rug-pull detector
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
│   ├── AegisX.HookBridge/                          # Pre-Invocation & Pre-Tool-Use hook CLI
│   │   ├── AegisX.HookBridge.csproj
│   │   ├── Program.cs
│   │   ├── HookDaemonClient.cs                     # Persistent/fast daemon evaluation client
│   │   └── HookPayloadParser.cs                    # Agent-specific hook payload parser & verdict formatter
│   │
│   ├── AegisX.LaunchShim/                          # Flicker-free S-1-5-12 restricted-token launcher
│   │   ├── AegisX.LaunchShim.csproj
│   │   ├── Program.cs
│   │   └── RestrictedTokenRunner.cs                # `CreateRestrictedToken` + direct npm/CLI runner
│   │
│   └── AegisX.Backend.Tests/                       # xUnit automated test suite (182 tests)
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
├── .agents/                                        # Repo-local multi-agent & Graphify rules/skills
│   ├── AGENTS.md
│   ├── agents/                                     # Agent role ownership specifications
│   │   ├── AGENT_1_BACKEND_INFRASTRUCTURE.md
│   │   ├── AGENT_2_DAEMON.md
│   │   ├── AGENT_3_MCP_PROXY.md
│   │   └── AGENT_4_QA_TESTS.md
│   ├── rules/graphify.md
│   ├── skills/graphify/                            # Local Graphify skill & reference docs
│   │   ├── SKILL.md
│   │   └── references/
│   └── workflows/graphify.md
│
└── graphify-out/                                   # Pre-built repo knowledge graph (no API keys required)
    ├── GRAPH_REPORT.md
    ├── graph.json
    ├── labels.json
    ├── .graphify_labels.json
    ├── .graphify_root
    └── manifest.json
```
