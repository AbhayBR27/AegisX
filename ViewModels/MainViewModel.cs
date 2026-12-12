using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Helpers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace AegisX.ViewModels;

public sealed class ProjectOverviewCardItem : ObservableObject
{
    private string _name = string.Empty;
    private string _path = string.Empty;
    private bool _isGuardAttached = true;
    private int _liveAgentCount;

    public required ProjectWorkspace Workspace { get; set; }

    public string Name
    {
        get => _name;
        set => SetProperty(ref _name, value);
    }

    public string Path
    {
        get => _path;
        set => SetProperty(ref _path, value);
    }

    public bool IsGuardAttached
    {
        get => _isGuardAttached;
        set
        {
            if (SetProperty(ref _isGuardAttached, value))
            {
                OnPropertyChanged(nameof(GuardPillText));
            }
        }
    }

    public string GuardPillText => IsGuardAttached ? "Guard Attached" : "Guard Detached";

    public int LiveAgentCount
    {
        get => _liveAgentCount;
        set
        {
            if (SetProperty(ref _liveAgentCount, value))
            {
                OnPropertyChanged(nameof(LiveAgentCountText));
                OnPropertyChanged(nameof(HasLiveAgents));
            }
        }
    }

    public bool HasLiveAgents => LiveAgentCount > 0;

    public string LiveAgentCountText => LiveAgentCount switch
    {
        0 => "0 running agents",
        1 => "1 running agent",
        _ => $"{LiveAgentCount} running agents"
    };
}

public sealed class MainViewModel : ObservableObject
{
    private readonly DispatcherQueue? _uiDispatcher;
    private readonly DispatcherQueueTimer? _uptimeTimer;
    private readonly HashSet<string> _sessionApprovedTools = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _localSimulatedApprovalIds = new(StringComparer.Ordinal);
    private readonly SecureGuardrailStore _guardrailStore;
    private readonly AegisPipeClient? _pipeClient;
    private readonly DaemonLifecycleService? _daemonLifecycle;
    private readonly WindowsNotificationService? _notificationService;
    private readonly StartupRegistrationService? _startupService;
    private readonly SemaphoreSlim _mutationLock = new(1, 1);

    private NavSection _activeSection = NavSection.Dashboard;
    private TelemetryFilter _telemetryFilter = TelemetryFilter.All;
    private string _selectedAgentArchetypeFilter = "All";
    private CliExecutionMode _cliExecutionMode = CliExecutionMode.Allow;
    private string _searchQuery = string.Empty;
    private TelemetryCall? _selectedCall;
    private ProjectWorkspace? _selectedWorkspace;
    private AgentConfig? _selectedAgent;
    private AgentItemViewModel? _selectedRunningAgent;

    private int _allowed24hBase;
    private int _blocked24hBase;
    private int _sessionAllowedDelta;
    private int _sessionBlockedDelta;

    private bool _pipeConnected;
    private bool _pipeEnabled = true;
    private bool _isApplyingInternalPipeState;
    private string _connectionStatusText = "Pipe: Starting daemon...";
    private string _pipeEndpoint = PipeEndpointHelper.DefaultEndpoint;
    private string _serviceVersion = "1.4.2";
    private string _daemonOwnershipText = "Daemon: Starting...";
    private string _lastErrorMessage = string.Empty;
    private bool _hasError;
    private bool _isBusy;
    private bool _runOnWindowsStartup;
    private int _inFlightMutationCount;
    private int _disposed;

    private CancellationTokenSource? _telemetrySearchCts;

    private DisplayProfile _selectedDisplayProfile = PolicyEngine.DisplayProfiles[0];
    private int _dpiScalePercent = 100;
    private double _currentRasterizationScale = 1.0;
    private ElementTheme _appTheme = App.LoadThemePreference();
    private bool _isTransparencyEnabled = App.LoadTransparencyPreference();

    public MainViewModel() : this(null, null, null, null)
    {
    }

    public MainViewModel(
        AegisPipeClient? pipeClient,
        DaemonLifecycleService? daemonLifecycle,
        WindowsNotificationService? notificationService = null,
        StartupRegistrationService? startupService = null)
    {
        _pipeClient = pipeClient;
        _daemonLifecycle = daemonLifecycle;
        _notificationService = notificationService;
        _startupService = startupService;
        _uiDispatcher = DispatcherQueue.GetForCurrentThread();
        _runOnWindowsStartup = _startupService?.IsStartupEnabled() ?? false;

        _guardrailStore = new SecureGuardrailStore();
        try
        {
            // Read-only initial cache load; AegisX.Daemon initializes and owns vault keys & manifests.
            Workspaces = new ObservableCollection<ProjectWorkspace>(_guardrailStore.LoadAllProjects());
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("MainViewModel", "Failed to warm up local SecureGuardrailStore.", ex);
            Workspaces = [];
            ReportNonFatalError($"Failed loading cached workspace guardrails: {ex.Message}");
        }

        ActiveProxies = [];
        DetectedAgents = [];
        FilteredDetectedAgents = [];
        SelectedWorkspaceRunningAgents = [];
        SelectedWorkspaceBasicRules = [];
        ProjectCards = [];
        AllTelemetryCalls = [];
        RecentEvents = [];
        FilteredTelemetryCalls = [];
        PendingApprovals = [];
        PendingCliApprovals = [];

        _selectedCall = null;
        _selectedWorkspace = null;
        _selectedAgent = null;
        _selectedRunningAgent = null;

        foreach (var ws in Workspaces)
        {
            AttachWorkspaceListeners(ws);
        }
        SyncProjectCards();

        if (_pipeClient is not null)
        {
            _pipeClient.ConnectionStateChanged += OnPipeConnectionStateChanged;
            _pipeClient.SnapshotReceived += OnPipeSnapshotReceived;
            _pipeClient.TelemetryAppended += OnPipeTelemetryAppended;
            _pipeClient.VerdictRecorded += OnPipeTelemetryAppended;
            _pipeClient.ApprovalRequested += OnPipeApprovalRequested;
            _pipeClient.ApprovalResolved += OnPipeApprovalResolved;
            _pipeClient.ProxiesUpdated += OnPipeProxiesUpdated;
            _pipeClient.AgentStarted += OnPipeAgentStarted;
            _pipeClient.AgentUpdated += OnPipeAgentUpdated;
            _pipeClient.AgentExited += OnPipeAgentExited;
            _pipeClient.ProjectRulesUpdated += OnPipeProjectRulesUpdated;
            _pipeClient.CliExecutionModeChanged += OnPipeCliExecutionModeChanged;
            _pipeClient.CliApprovalRequested += OnPipeCliApprovalRequested;
            _pipeClient.CliApprovalResolved += OnPipeCliApprovalResolved;
            _pipeClient.NonFatalError += OnPipeNonFatalError;
        }
        else
        {
            _connectionStatusText = "Pipe: Offline (No IPC Client)";
            _daemonOwnershipText = "Offline";
        }

        if (_notificationService is not null)
        {
            _notificationService.CliApprovalDecisionSubmitted += OnToastCliApprovalDecisionSubmitted;
        }

        if (_uiDispatcher is not null)
        {
            _uptimeTimer = _uiDispatcher.CreateTimer();
            _uptimeTimer.Interval = TimeSpan.FromSeconds(1);
            _uptimeTimer.Tick += (_, _) =>
            {
                foreach (var proxy in ActiveProxies)
                {
                    proxy.UptimeSeconds++;
                }
            };
            _uptimeTimer.Start();
        }

        _ = RehydrateFutureAccessSafeAsync();
    }

    public ObservableCollection<ProjectWorkspace> Workspaces { get; }
    public ObservableCollection<ActiveProxy> ActiveProxies { get; }
    public ObservableCollection<AgentItemViewModel> DetectedAgents { get; }
    public ObservableCollection<AgentItemViewModel> FilteredDetectedAgents { get; }
    public ObservableCollection<AgentItemViewModel> SelectedWorkspaceRunningAgents { get; }
    public ObservableCollection<TelemetryCall> AllTelemetryCalls { get; }
    public ObservableCollection<TelemetryCall> FilteredTelemetryCalls { get; }
    public ObservableCollection<TelemetryCall> RecentEvents { get; }
    public ObservableCollection<CliApprovalPromptDto> PendingCliApprovals { get; }

    public CliExecutionMode CliExecutionMode
    {
        get => _cliExecutionMode;
        private set
        {
            if (SetProperty(ref _cliExecutionMode, value))
            {
                OnPropertyChanged(nameof(CliGuardModeLabel));
                OnPropertyChanged(nameof(BlockAgentsButtonText));
                OnPropertyChanged(nameof(IsCliModeAllow));
                OnPropertyChanged(nameof(IsCliModeAskUser));
                OnPropertyChanged(nameof(IsCliModeBlock));
            }
        }
    }

    public string CliGuardModeLabel => CliExecutionMode switch
    {
        CliExecutionMode.AskUser => "Ask User",
        CliExecutionMode.Block => "Block",
        _ => "Allow"
    };

    public string BlockAgentsButtonText => $"Block Agents: {CliGuardModeLabel}";
    public bool IsCliModeAllow => CliExecutionMode == CliExecutionMode.Allow;
    public bool IsCliModeAskUser => CliExecutionMode == CliExecutionMode.AskUser;
    public bool IsCliModeBlock => CliExecutionMode == CliExecutionMode.Block;
    public bool HasPendingCliApprovals => PendingCliApprovals.Count > 0;
    public string PendingCliBannerHeader =>
        PendingCliApprovals.Count > 1
            ? $"CLI Agents Paused Pending Approval ({PendingCliApprovals.Count})"
            : "CLI Agent Paused Pending Approval";
    public ObservableCollection<PendingApprovalRequest> PendingApprovals { get; }

    public IEnumerable<AgentConfig> AllAgents => Workspaces.SelectMany(w => w.Agents);

    public string StorageBadgeText => "Encrypted • HKDF + AES-256-GCM";
    public string ServiceVersionText => $"Service v{_serviceVersion}";

    public NavSection ActiveSection
    {
        get => _activeSection;
        set => SetProperty(ref _activeSection, value);
    }

    public TelemetryFilter TelemetryFilter
    {
        get => _telemetryFilter;
        set
        {
            if (SetProperty(ref _telemetryFilter, value))
            {
                RefreshFilteredTelemetry();
                TriggerDaemonTelemetryQuery();
            }
        }
    }

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value))
            {
                RefreshFilteredTelemetry();
                TriggerDaemonTelemetryQuery();
            }
        }
    }

    public TelemetryCall? SelectedCall
    {
        get => _selectedCall;
        set
        {
            if (SetProperty(ref _selectedCall, value))
                OnPropertyChanged(nameof(HasSelectedCall));
        }
    }

    public bool HasSelectedCall => SelectedCall is not null;

    public ObservableCollection<ToolPermission> SelectedWorkspaceBasicRules { get; }
    public ObservableCollection<ProjectOverviewCardItem> ProjectCards { get; }

    public ProjectWorkspace? SelectedWorkspace
    {
        get => _selectedWorkspace;
        private set
        {
            if (SetProperty(ref _selectedWorkspace, value))
            {
                SyncSelectedWorkspaceBasicRules(value);
                OnPropertyChanged(nameof(SelectedWorkspaceHeaderTitle));
                OnPropertyChanged(nameof(SelectedWorkspaceSubtitle));
                OnPropertyChanged(nameof(SelectedWorkspaceGuardLabel));
                OnPropertyChanged(nameof(SelectedWorkspaceGuardAttached));
                OnPropertyChanged(nameof(SelectedWorkspaceGuardDetached));
                OnPropertyChanged(nameof(HasSelectedWorkspace));
                OnPropertyChanged(nameof(SelectedAgentCanDelete));
                SyncSelectedWorkspaceRunningAgents();
                RaiseProjectNavigationProperties();
            }
        }
    }

    public AgentConfig? SelectedAgent
    {
        get => _selectedAgent;
        set
        {
            if (SetProperty(ref _selectedAgent, value))
            {
                if (value is null)
                {
                    SelectedRunningAgent = null;
                }

                OnPropertyChanged(nameof(SelectedWorkspaceHeaderTitle));
                OnPropertyChanged(nameof(HasSelectedAgent));
                OnPropertyChanged(nameof(CanConfigureLiveAgent));
                OnPropertyChanged(nameof(ShowNoLiveAgentSelectedBanner));
                OnPropertyChanged(nameof(SelectedAgentCanDelete));
                OnPropertyChanged(nameof(SelectedRunningAgentArchetype));
                OnPropertyChanged(nameof(SelectedRunningAgentPidText));
                RaiseProjectNavigationProperties();
            }
        }
    }

    public AgentItemViewModel? SelectedRunningAgent
    {
        get => _selectedRunningAgent;
        private set
        {
            if (SetProperty(ref _selectedRunningAgent, value))
            {
                OnPropertyChanged(nameof(SelectedRunningAgentArchetype));
                OnPropertyChanged(nameof(SelectedRunningAgentPidText));
            }
        }
    }

    public bool HasWorkspaces => Workspaces.Count > 0;
    public bool HasNoWorkspaces => Workspaces.Count == 0;
    public bool HasSelectedWorkspace => SelectedWorkspace is not null;
    public bool HasSelectedAgent => SelectedAgent is not null;
    public bool CanConfigureLiveAgent => SelectedWorkspace is not null && SelectedAgent is not null && HasSelectedWorkspaceRunningAgents;
    public bool IsProjectsOverview => SelectedWorkspace is null;
    public bool IsAgentRulesDetail => CanConfigureLiveAgent;
    public bool IsProjectDetail => SelectedWorkspace is not null && !IsAgentRulesDetail;
    public string SelectedRunningAgentArchetype => SelectedRunningAgent?.AgentArchetype ?? "Agentic CLI";
    public string SelectedRunningAgentPidText => SelectedRunningAgent?.PidText ?? string.Empty;
    public bool ShowNoLiveAgentSelectedBanner => SelectedWorkspace is not null && !CanConfigureLiveAgent;
    public bool SelectedAgentCanDelete => SelectedWorkspace is not null && SelectedAgent is not null;
    public string SelectedWorkspaceHeaderTitle =>
        SelectedWorkspace is null
            ? "No Project Selected"
            : SelectedAgent is not null
                ? $"{SelectedWorkspace.Name}  •  {SelectedAgent.Name}"
                : SelectedWorkspace.Name;
    public string SelectedWorkspaceSubtitle => SelectedWorkspace is null ? "Workspace: None selected" : SelectedWorkspace.WorkspaceSubtitle;
    public bool SelectedWorkspaceGuardAttached => SelectedWorkspace?.IsGuardAttached ?? true;
    public bool SelectedWorkspaceGuardDetached => SelectedWorkspace is not null && !SelectedWorkspace.IsGuardAttached;
    public string SelectedWorkspaceGuardLabel => SelectedWorkspace?.IsGuardAttached == true ? "Guard Attached" : "Guard Detached";

    public PendingApprovalRequest? PendingApproval => PendingApprovals.FirstOrDefault();
    public bool HasPendingApproval => PendingApprovals.Count > 0;
    public string PendingApprovalButtonText =>
        PendingApprovals.Count > 1
            ? $"Review Pending ({PendingApprovals.Count})"
            : "Review Pending Prompt";

    /// <summary>
    /// True only when an active, subscribed Named Pipe session is verified connected to AegisX.Daemon.
    /// </summary>
    public bool PipeConnected
    {
        get => _pipeConnected;
        private set
        {
            if (SetProperty(ref _pipeConnected, value))
            {
                OnPropertyChanged(nameof(PipeStatusText));
                OnPropertyChanged(nameof(GuardBannerText));
            }
        }
    }

    /// <summary>
    /// User toggle controlling whether the console maintains the Named Pipe connection (ON vs Paused).
    /// </summary>
    public bool PipeEnabled
    {
        get => _pipeEnabled;
        set
        {
            if (SetProperty(ref _pipeEnabled, value))
            {
                OnPropertyChanged(nameof(PipeStatusText));
                if (!_isApplyingInternalPipeState && _pipeClient is not null)
                {
                    _ = SetUserPipeEnabledAsync(value);
                }
            }
        }
    }

    public string PipeStatusText => _connectionStatusText;

    public string PipeEndpoint
    {
        get => _pipeEndpoint;
        set
        {
            if (SetProperty(ref _pipeEndpoint, value))
            {
                OnPropertyChanged(nameof(NamedPipeBannerText));
            }
        }
    }

    public string NamedPipeBannerText => $"Named Pipe {PipeEndpoint}";

    public string DaemonOwnershipText
    {
        get => _daemonOwnershipText;
        private set => SetProperty(ref _daemonOwnershipText, value);
    }

    public string LastErrorMessage
    {
        get => _lastErrorMessage;
        private set => SetProperty(ref _lastErrorMessage, value);
    }

    public bool HasError
    {
        get => _hasError;
        private set => SetProperty(ref _hasError, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetProperty(ref _isBusy, value);
    }

    public DashboardKpis Kpis => PolicyEngine.ComputeDashboardKpis(
        Workspaces,
        LiveAgentCount,
        _allowed24hBase,
        _blocked24hBase,
        _sessionAllowedDelta,
        _sessionBlockedDelta);

    public int LiveAgentCount => DetectedAgents.Count;
    public string LiveAgentsHeading => $"LIVE RUNNING AGENTS ({DetectedAgents.Count})";
    public string SelectedAgentArchetypeFilter
    {
        get => _selectedAgentArchetypeFilter;
        set
        {
            var normalized = string.IsNullOrWhiteSpace(value) ? "All" : value;
            if (SetProperty(ref _selectedAgentArchetypeFilter, normalized))
            {
                SyncFilteredDetectedAgents();
                RaiseAgentFilterProperties();
            }
        }
    }

    public string AgentFilterAllLabel => $"All ({DetectedAgents.Count})";
    public string AgentFilterIdeLabel =>
        $"Agentic IDE ({DetectedAgents.Count(a => string.Equals(a.AgentArchetype, "Agentic IDE", StringComparison.OrdinalIgnoreCase))})";
    public string AgentFilterAppLabel =>
        $"Agentic App ({DetectedAgents.Count(a => string.Equals(a.AgentArchetype, "Agentic App", StringComparison.OrdinalIgnoreCase))})";
    public string AgentFilterCliLabel =>
        $"Agentic CLI ({DetectedAgents.Count(a => string.Equals(a.AgentArchetype, "Agentic CLI", StringComparison.OrdinalIgnoreCase))})";
    public bool HasFilteredDetectedAgents => FilteredDetectedAgents.Count > 0;
    public bool ShowNoMatchingFilteredAgentsEmptyState => DetectedAgents.Count > 0 && FilteredDetectedAgents.Count == 0;
    public bool HasSelectedWorkspaceRunningAgents => SelectedWorkspaceRunningAgents.Count > 0;
    public string SelectedWorkspaceRunningAgentsHeading =>
        $"ACTIVE AGENTS UNDER THIS PROJECT ({SelectedWorkspaceRunningAgents.Count})";

    public string GuardBannerText
    {
        get
        {
            var k = Kpis;
            string guardState = PipeConnected ? "Active" : "Paused / Reconnecting";
            string projLabel = k.ActiveGuardedProjects == 1 ? "Project" : "Projects";
            string agentLabel = LiveAgentCount == 1 ? "Agent" : "Agents";
            return $"AegisX Guard {guardState} • {k.ActiveGuardedProjects} {projLabel} Guarded • {LiveAgentCount} {agentLabel} Running";
        }
    }

    public string ActiveProxiesHeading => $"ACTIVE PROXIES ({ActiveProxies.Count})";

    public DisplayProfile SelectedDisplayProfile
    {
        get => _selectedDisplayProfile;
        set
        {
            if (SetProperty(ref _selectedDisplayProfile, value))
                RaiseDpiProperties();
        }
    }

    public int DpiScalePercent
    {
        get => _dpiScalePercent;
        set
        {
            if (SetProperty(ref _dpiScalePercent, value))
                RaiseDpiProperties();
        }
    }

    public double CurrentRasterizationScale
    {
        get => _currentRasterizationScale;
        set
        {
            if (SetProperty(ref _currentRasterizationScale, value))
                RaiseDpiProperties();
        }
    }

    public ElementTheme AppTheme
    {
        get => _appTheme;
        set => SetProperty(ref _appTheme, value);
    }

    public bool IsTransparencyEnabled
    {
        get => _isTransparencyEnabled;
        private set => SetProperty(ref _isTransparencyEnabled, value);
    }

    public void SetTransparencyEnabled(bool enabled)
    {
        IsTransparencyEnabled = enabled;
        App.ApplyTransparency(enabled);
    }

    public bool RunOnWindowsStartup
    {
        get => _runOnWindowsStartup;
        private set => SetProperty(ref _runOnWindowsStartup, value);
    }

    public void RefreshStartupState()
    {
        if (_startupService is null)
        {
            return;
        }

        RunOnWindowsStartup = _startupService.IsStartupEnabled();
    }

    public bool SetWindowsStartupEnabled(bool enable)
    {
        if (_startupService is null)
        {
            return false;
        }

        bool saved = _startupService.SetStartupEnabled(enable);
        RunOnWindowsStartup = _startupService.IsStartupEnabled();
        return saved;
    }

    public DpiMetrics CurrentDpiMetrics => PolicyEngine.ComputeDpiMetrics(SelectedDisplayProfile, DpiScalePercent);
    public string LogicalCanvasText => $"{CurrentDpiMetrics.EffectiveLogicalWidth}×{CurrentDpiMetrics.EffectiveLogicalHeight}";
    public string ScaleFactorText => $"{CurrentDpiMetrics.ScaleRatio:F2}x";
    public string LiveMonitorScaleText => $"{CurrentRasterizationScale * 100:0}% ({CurrentRasterizationScale:F2}x)";
    public string SnappedHairlineText => $"{DpiScalingHelper.SnapHairlineToPixel(CurrentRasterizationScale):F3} DIP";
    public string ReadinessText => CurrentDpiMetrics.IsOptimalFor4K ? "OPTIMAL DIP" : "SUB-OPTIMAL";
    public bool Is4KOptimal => CurrentDpiMetrics.IsOptimalFor4K;

    public async Task InitializeBackendAsync()
    {
        if (_pipeClient is null)
        {
            return;
        }

        try
        {
            await _pipeClient.StartAsync(PipeEndpoint).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("MainViewModel", "Failed initializing backend connection.", ex);
            PostToUi(() => ReportNonFatalError($"Failed starting AegisX backend connection: {ex.Message}"));
        }
    }

    public async Task ReconnectBackendAsync()
    {
        if (_pipeClient is null)
        {
            ReportNonFatalError("IPC pipe client is unavailable in this session.");
            return;
        }

        ClearError();
        _isApplyingInternalPipeState = true;
        try
        {
            PipeEnabled = true;
        }
        finally
        {
            _isApplyingInternalPipeState = false;
        }

        try
        {
            var normalized = PipeEndpointHelper.NormalizeEndpoint(PipeEndpoint);
            if (!string.Equals(PipeEndpoint, normalized, StringComparison.Ordinal))
            {
                PipeEndpoint = normalized;
            }

            await _pipeClient.ReconnectAsync(normalized).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", "Manual reconnect failed.", ex);
            PostToUi(() => ReportNonFatalError($"Invalid pipe endpoint or reconnect failure: {ex.Message}"));
        }
    }

    public void ReportNonFatalError(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        PostToUi(() =>
        {
            LastErrorMessage = message;
            HasError = true;
        });
    }

    public void ClearError()
    {
        PostToUi(() =>
        {
            HasError = false;
            LastErrorMessage = string.Empty;
        });
    }

    public void Shutdown()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _uptimeTimer?.Stop(); } catch { }
        try { _telemetrySearchCts?.Cancel(); } catch { }

        if (_pipeClient is not null)
        {
            _pipeClient.ConnectionStateChanged -= OnPipeConnectionStateChanged;
            _pipeClient.SnapshotReceived -= OnPipeSnapshotReceived;
            _pipeClient.TelemetryAppended -= OnPipeTelemetryAppended;
            _pipeClient.VerdictRecorded -= OnPipeTelemetryAppended;
            _pipeClient.ApprovalRequested -= OnPipeApprovalRequested;
            _pipeClient.ApprovalResolved -= OnPipeApprovalResolved;
            _pipeClient.ProxiesUpdated -= OnPipeProxiesUpdated;
            _pipeClient.AgentStarted -= OnPipeAgentStarted;
            _pipeClient.AgentUpdated -= OnPipeAgentUpdated;
            _pipeClient.AgentExited -= OnPipeAgentExited;
            _pipeClient.ProjectRulesUpdated -= OnPipeProjectRulesUpdated;
            _pipeClient.CliExecutionModeChanged -= OnPipeCliExecutionModeChanged;
            _pipeClient.CliApprovalRequested -= OnPipeCliApprovalRequested;
            _pipeClient.CliApprovalResolved -= OnPipeCliApprovalResolved;
            _pipeClient.NonFatalError -= OnPipeNonFatalError;
        }

        if (_notificationService is not null)
        {
            _notificationService.CliApprovalDecisionSubmitted -= OnToastCliApprovalDecisionSubmitted;
        }
    }

    public void SelectWorkspace(ProjectWorkspace workspace, AgentConfig? preferredAgent = null)
    {
        // When disconnected from live daemon, reload latest DPAPI-encrypted guardrails from disk.
        if (_pipeClient is not { IsConnected: true })
        {
            var persisted = _guardrailStore.LoadProject(workspace.Id);
            if (persisted is not null)
            {
                ApplyPersistedWorkspaceGuardrails(workspace, persisted);
            }
        }

        SelectedWorkspace = workspace;

        AgentConfig? targetAgent = null;
        if (preferredAgent is not null)
        {
            targetAgent = workspace.Agents.FirstOrDefault(a => a.Id == preferredAgent.Id);
        }

        if (targetAgent is not null && !IsAgentCurrentlyRunningInWorkspace(workspace, targetAgent))
        {
            targetAgent = null;
        }

        SelectedRunningAgent = targetAgent is not null
            ? ResolveMatchingLiveAgent(workspace, targetAgent)
            : null;
        SelectedAgent = targetAgent;
        SyncSelectedWorkspaceBasicRules(workspace);
        OnPropertyChanged(nameof(SelectedWorkspaceGuardAttached));
        OnPropertyChanged(nameof(SelectedWorkspaceGuardDetached));
        OnPropertyChanged(nameof(SelectedWorkspaceGuardLabel));

        RaiseProjectNavigationProperties();
        RaiseDashboardComputedProperties();
        OnPropertyChanged(nameof(AllAgents));
    }

    public void OpenWorkspaceDetail(ProjectWorkspace workspace) => SelectWorkspace(workspace);

    public void CloseWorkspaceToOverview()
    {
        SelectedRunningAgent = null;
        SelectedAgent = null;
        SelectedWorkspace = null;
        RaiseProjectNavigationProperties();
    }

    public void CloseAgentRulesToProjectDetail()
    {
        SelectedRunningAgent = null;
        SelectedAgent = null;
        RaiseProjectNavigationProperties();
    }

    private void RaiseProjectNavigationProperties()
    {
        OnPropertyChanged(nameof(IsProjectsOverview));
        OnPropertyChanged(nameof(IsProjectDetail));
        OnPropertyChanged(nameof(IsAgentRulesDetail));
    }

    public Task<(bool Ok, string? Error)> ToggleWorkspaceGuardAsync(ProjectWorkspace workspace, bool enabled) =>
        SetWorkspaceGuardAttachedAsync(workspace, enabled);

    public Task<(bool Ok, string? Error)> SetSelectedWorkspaceGuardAttachedAsync(bool attached)
    {
        if (SelectedWorkspace is null)
        {
            return Task.FromResult<(bool, string?)>((false, "No project workspace selected."));
        }

        return SetWorkspaceGuardAttachedAsync(SelectedWorkspace, attached);
    }

    public Task<(bool Ok, string? Error)> SetWorkspaceGuardAttachedAsync(ProjectWorkspace workspace, bool attached)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            var targetWs = Workspaces.FirstOrDefault(w => string.Equals(w.Id, workspace.Id, StringComparison.OrdinalIgnoreCase))
                ?? workspace;

            if (_pipeClient is { IsConnected: true })
            {
                var resp = await _pipeClient.SetWorkspaceGuardAttachedAsync(
                    new WorkspaceSetGuardAttachedRequest(targetWs.Id, attached)).ConfigureAwait(true);

                if (!resp.Ok)
                {
                    return (false, resp.Error ?? "Failed to update workspace Attach Guard state.");
                }

                if (resp.Workspace is not null)
                {
                    ApplyPersistedWorkspaceGuardrails(targetWs, FromDto(resp.Workspace));
                }
                else
                {
                    targetWs.IsGuardAttached = attached;
                }
            }
            else
            {
                targetWs.IsGuardAttached = attached;
            }

            if (!ReferenceEquals(targetWs, workspace))
            {
                workspace.IsGuardAttached = targetWs.IsGuardAttached;
            }

            SaveWorkspaceLocal(targetWs);
            OnPropertyChanged(nameof(SelectedWorkspaceGuardAttached));
            OnPropertyChanged(nameof(SelectedWorkspaceGuardDetached));
            OnPropertyChanged(nameof(SelectedWorkspaceGuardLabel));
            RaiseDashboardComputedProperties();
            return (true, null);
        }, "set workspace Attach Guard");
    }

    public Task<(bool Ok, string? Error)> SetBasicRuleDecisionAsync(ToolPermission basicRule, PolicyRuleDecision decision)
    {
        var workspace = SelectedWorkspace;
        if (workspace is null)
        {
            return Task.FromResult<(bool, string?)>((false, "No project workspace selected."));
        }

        var clamped = decision == PolicyRuleDecision.Block ? PolicyRuleDecision.Block : PolicyRuleDecision.Allow;
        var canonical = ToolActionMapper.NormalizeTool(basicRule.Tool);

        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            var nextBasicRules = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules)
                .Select(r => string.Equals(r.Tool, canonical, StringComparison.OrdinalIgnoreCase)
                    ? new ToolPermission { Tool = r.Tool, Scope = r.Scope, Decision = clamped, IsCustomized = false }
                    : new ToolPermission { Tool = r.Tool, Scope = r.Scope, Decision = r.Decision, IsCustomized = false })
                .ToList();

            if (_pipeClient is { IsConnected: true })
            {
                var resp = await _pipeClient.UpdateWorkspaceBasicRulesAsync(
                    new WorkspaceUpdateBasicRulesRequest(
                        workspace.Id,
                        nextBasicRules.Select(r => r.ToDto()).ToList())).ConfigureAwait(true);

                if (!resp.Ok)
                {
                    return (false, resp.Error ?? "Failed updating project Basic Rules.");
                }

                if (resp.Workspace is not null)
                {
                    ApplyPersistedWorkspaceGuardrails(workspace, FromDto(resp.Workspace));
                }
            }
            else
            {
                workspace.BasicRules.Clear();
                foreach (var r in nextBasicRules)
                {
                    workspace.BasicRules.Add(r);
                }

                foreach (var ag in workspace.Agents)
                {
                    for (int i = 0; i < ag.Permissions.Count; i++)
                    {
                        var p = ag.Permissions[i];
                        var normTool = ToolActionMapper.NormalizeTool(p.Tool);
                        if (string.Equals(normTool, canonical, StringComparison.OrdinalIgnoreCase) && !p.IsCustomized)
                        {
                            if (!string.Equals(p.Tool, canonical, StringComparison.Ordinal))
                            {
                                ag.Permissions[i] = new ToolPermission
                                {
                                    Tool = canonical,
                                    Scope = p.Scope,
                                    Decision = clamped,
                                    IsCustomized = false
                                };
                            }
                            else
                            {
                                p.Decision = clamped;
                            }
                        }
                    }
                }
            }

            SyncSelectedWorkspaceBasicRules(workspace);
            SaveWorkspaceLocal(workspace);
            return (true, null);
        }, "update Basic Rules");
    }

    public Task<(bool Ok, string? Error)> SelectOrConfigureLiveAgentAsync(AgentItemViewModel liveAgent)
    {
        var workspace = SelectedWorkspace;
        if (workspace is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project workspace first."));
        }

        var existing = (!string.IsNullOrWhiteSpace(liveAgent.MatchedAgentId)
            ? workspace.Agents.FirstOrDefault(a => string.Equals(a.Id, liveAgent.MatchedAgentId, StringComparison.OrdinalIgnoreCase))
            : null) ?? workspace.Agents.FirstOrDefault(a => string.Equals(a.Name, liveAgent.Name, StringComparison.OrdinalIgnoreCase));

        if (existing is not null)
        {
            SelectedRunningAgent = liveAgent;
            SelectedAgent = existing;
            return Task.FromResult<(bool, string?)>((true, null));
        }

        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            AgentConfig created;
            if (_pipeClient is { IsConnected: true })
            {
                var resp = await _pipeClient.AddAgentAsync(
                    new AgentAddRequest(workspace.Id, liveAgent.Name)).ConfigureAwait(true);
                if (!resp.Ok || resp.Agent is null)
                {
                    return (false, resp.Error ?? $"Failed creating profile for live agent '{liveAgent.Name}'.");
                }

                created = FromDto(resp.Agent);
            }
            else
            {
                created = CreateDefaultAgent(
                    workspace.Id,
                    workspace.Name,
                    workspace.Path,
                    liveAgent.Name,
                    guardEnabled: true,
                    workspace.BasicRules);
            }

            workspace.Agents.Add(created);
            liveAgent.MatchedAgentId = created.Id;
            SaveWorkspaceLocal(workspace);
            SelectedRunningAgent = liveAgent;
            SelectedAgent = created;
            OnPropertyChanged(nameof(AllAgents));
            OnPropertyChanged(nameof(SelectedAgentCanDelete));
            return (true, null);
        }, "configure live agent rules");
    }

    public Task<(bool Ok, string? Error)> SetSelectedAgentGuardAttachedAsync(bool enabled)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "No agent selected."));
        }

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            guardAttached: enabled,
            nextPermissions: agent.Permissions.ToList(),
            nextPathPatterns: agent.PathJailPatterns.ToList(),
            nextRegexPatterns: agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () => agent.GuardAttached = enabled);
    }

    public Task<(bool Ok, string? Error)> SetToolPermissionDecisionAsync(ToolPermission permission, PolicyRuleDecision decision)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "No agent selected."));
        }

        var canonical = ToolActionMapper.NormalizeTool(permission.Tool);
        var markCustomized = permission.IsCustomized || ToolActionMapper.IsBasicRuleTool(canonical);

        var updatedPermissions = agent.Permissions
            .Select(p => ReferenceEquals(p, permission)
                ? new ToolPermission { Tool = p.Tool, Scope = p.Scope, Decision = decision, IsCustomized = markCustomized }
                : p)
            .ToList();

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            updatedPermissions,
            agent.PathJailPatterns.ToList(),
            agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () =>
            {
                permission.Decision = decision;
                permission.IsCustomized = markCustomized;
            });
    }

    public Task<(bool Ok, string? Error)> TryAddOrUpdateToolPermissionAsync(
        string toolName,
        string scope,
        PolicyRuleDecision decision)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var trimmedTool = ToolActionMapper.NormalizeTool(toolName);
        var trimmedScope = (scope ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmedTool))
        {
            return Task.FromResult<(bool, string?)>((false, "Tool name is required (e.g. fetch_url)."));
        }

        if (string.IsNullOrEmpty(trimmedScope))
        {
            trimmedScope = "Custom tool guardrail";
        }

        bool isBasicTool = ToolActionMapper.IsBasicRuleTool(trimmedTool);
        var nextPermissions = new List<ToolPermission>(agent.Permissions.Count + 1);
        bool replaced = false;
        foreach (var perm in agent.Permissions)
        {
            if (string.Equals(ToolActionMapper.NormalizeTool(perm.Tool), trimmedTool, StringComparison.OrdinalIgnoreCase))
            {
                nextPermissions.Add(new ToolPermission { Tool = trimmedTool, Scope = trimmedScope, Decision = decision, IsCustomized = isBasicTool || perm.IsCustomized });
                replaced = true;
            }
            else
            {
                nextPermissions.Add(perm);
            }
        }

        if (!replaced)
        {
            nextPermissions.Add(new ToolPermission { Tool = trimmedTool, Scope = trimmedScope, Decision = decision, IsCustomized = isBasicTool });
        }

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            nextPermissions,
            agent.PathJailPatterns.ToList(),
            agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () =>
            {
                var existing = agent.Permissions.FirstOrDefault(
                    p => string.Equals(ToolActionMapper.NormalizeTool(p.Tool), trimmedTool, StringComparison.OrdinalIgnoreCase));
                if (existing is not null)
                {
                    int idx = agent.Permissions.IndexOf(existing);
                    if (!string.Equals(existing.Tool, trimmedTool, StringComparison.Ordinal) && idx >= 0)
                    {
                        agent.Permissions[idx] = new ToolPermission
                        {
                            Tool = trimmedTool,
                            Scope = trimmedScope,
                            Decision = decision,
                            IsCustomized = isBasicTool || existing.IsCustomized
                        };
                    }
                    else
                    {
                        existing.Scope = trimmedScope;
                        existing.Decision = decision;
                        existing.IsCustomized = isBasicTool || existing.IsCustomized;
                    }
                }
                else
                {
                    agent.Permissions.Add(new ToolPermission
                    {
                        Tool = trimmedTool,
                        Scope = trimmedScope,
                        Decision = decision,
                        IsCustomized = isBasicTool
                    });
                }
            });
    }

    public Task<(bool Ok, string? Error)> RemoveToolPermissionAsync(ToolPermission permission)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var canonical = ToolActionMapper.NormalizeTool(permission.Tool);
        if (ToolActionMapper.IsBasicRuleTool(canonical) && SelectedWorkspace is not null)
        {
            var basicMatch = ToolActionMapper.NormalizeBasicRules(SelectedWorkspace.BasicRules)
                .FirstOrDefault(r => string.Equals(r.Tool, canonical, StringComparison.OrdinalIgnoreCase));
            var inheritedDecision = basicMatch?.Decision ?? PolicyRuleDecision.Allow;

            var resetPermissions = agent.Permissions
                .Select(p => ReferenceEquals(p, permission)
                    ? new ToolPermission { Tool = canonical, Scope = p.Scope, Decision = inheritedDecision, IsCustomized = false }
                    : p)
                .ToList();

            return UpdateSelectedAgentRulesRemoteOrLocalAsync(
                agent,
                agent.GuardAttached,
                resetPermissions,
                agent.PathJailPatterns.ToList(),
                agent.ShellRegexPatterns.ToList(),
                commitUiChanges: () =>
                {
                    int idx = agent.Permissions.IndexOf(permission);
                    if (!string.Equals(permission.Tool, canonical, StringComparison.Ordinal) && idx >= 0)
                    {
                        agent.Permissions[idx] = new ToolPermission
                        {
                            Tool = canonical,
                            Scope = permission.Scope,
                            Decision = inheritedDecision,
                            IsCustomized = false
                        };
                    }
                    else
                    {
                        permission.Decision = inheritedDecision;
                        permission.IsCustomized = false;
                    }
                });
        }

        var nextPermissions = agent.Permissions.Where(p => !ReferenceEquals(p, permission)).ToList();
        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            nextPermissions,
            agent.PathJailPatterns.ToList(),
            agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () => agent.Permissions.Remove(permission));
    }

    public Task<(bool Ok, string? Error)> AddPathJailPatternAsync(string pattern)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var trimmed = (pattern ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return Task.FromResult<(bool, string?)>((false, "Enter a path jail pattern."));
        }

        if (agent.PathJailPatterns.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
        {
            return Task.FromResult<(bool, string?)>((false, "This path pattern already exists."));
        }

        var nextPatterns = agent.PathJailPatterns.ToList();
        nextPatterns.Add(trimmed);

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            agent.Permissions.ToList(),
            nextPatterns,
            agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () => agent.PathJailPatterns.Add(trimmed));
    }

    public Task<(bool Ok, string? Error)> UpdatePathJailPatternAsync(string oldPattern, string newPattern)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var trimmedNew = (newPattern ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmedNew))
        {
            return Task.FromResult<(bool, string?)>((false, "Pattern cannot be empty."));
        }

        int index = agent.PathJailPatterns.IndexOf(oldPattern);
        if (index < 0)
        {
            return Task.FromResult<(bool, string?)>((false, "Pattern not found."));
        }

        if (!string.Equals(oldPattern, trimmedNew, StringComparison.OrdinalIgnoreCase) &&
            agent.PathJailPatterns.Contains(trimmedNew, StringComparer.OrdinalIgnoreCase))
        {
            return Task.FromResult<(bool, string?)>((false, "Duplicate path jail pattern."));
        }

        var nextPatterns = agent.PathJailPatterns.ToList();
        nextPatterns[index] = trimmedNew;

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            agent.Permissions.ToList(),
            nextPatterns,
            agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () =>
            {
                int currentIdx = agent.PathJailPatterns.IndexOf(oldPattern);
                if (currentIdx >= 0)
                {
                    agent.PathJailPatterns[currentIdx] = trimmedNew;
                }
            });
    }

    public Task<(bool Ok, string? Error)> RemovePathJailPatternAsync(string pattern)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var nextPatterns = agent.PathJailPatterns.Where(p => !string.Equals(p, pattern, StringComparison.Ordinal)).ToList();
        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            agent.Permissions.ToList(),
            nextPatterns,
            agent.ShellRegexPatterns.ToList(),
            commitUiChanges: () => agent.PathJailPatterns.Remove(pattern));
    }

    public Task<(bool Ok, string? Error)> TryAddShellRegexPatternAsync(string pattern)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var trimmed = (pattern ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return Task.FromResult<(bool, string?)>((false, "Enter a regular expression pattern."));
        }

        try
        {
            _ = new Regex(trimmed, RegexOptions.IgnoreCase);
        }
        catch (ArgumentException)
        {
            return Task.FromResult<(bool, string?)>((false, "Invalid regular expression syntax."));
        }

        if (agent.ShellRegexPatterns.Contains(trimmed))
        {
            return Task.FromResult<(bool, string?)>((true, null));
        }

        var nextRegexes = agent.ShellRegexPatterns.ToList();
        nextRegexes.Add(trimmed);

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            agent.Permissions.ToList(),
            agent.PathJailPatterns.ToList(),
            nextRegexes,
            commitUiChanges: () =>
            {
                if (!agent.ShellRegexPatterns.Contains(trimmed))
                {
                    agent.ShellRegexPatterns.Add(trimmed);
                }
            });
    }

    public Task<(bool Ok, string? Error)> TryUpdateShellRegexPatternAsync(string oldPattern, string newPattern)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var trimmedNew = (newPattern ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmedNew))
        {
            return Task.FromResult<(bool, string?)>((false, "Pattern cannot be empty."));
        }

        try
        {
            _ = new Regex(trimmedNew, RegexOptions.IgnoreCase);
        }
        catch (ArgumentException)
        {
            return Task.FromResult<(bool, string?)>((false, "Invalid regular expression syntax."));
        }

        int index = agent.ShellRegexPatterns.IndexOf(oldPattern);
        if (index < 0)
        {
            return Task.FromResult<(bool, string?)>((false, "Pattern not found."));
        }

        var nextRegexes = agent.ShellRegexPatterns.ToList();
        nextRegexes[index] = trimmedNew;

        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            agent.Permissions.ToList(),
            agent.PathJailPatterns.ToList(),
            nextRegexes,
            commitUiChanges: () =>
            {
                int currentIdx = agent.ShellRegexPatterns.IndexOf(oldPattern);
                if (currentIdx >= 0)
                {
                    agent.ShellRegexPatterns[currentIdx] = trimmedNew;
                }
            });
    }

    public Task<(bool Ok, string? Error)> RemoveShellRegexPatternAsync(string pattern)
    {
        var agent = SelectedAgent;
        if (agent is null)
        {
            return Task.FromResult<(bool, string?)>((false, "Select a project agent first."));
        }

        var nextRegexes = agent.ShellRegexPatterns.Where(p => !string.Equals(p, pattern, StringComparison.Ordinal)).ToList();
        return UpdateSelectedAgentRulesRemoteOrLocalAsync(
            agent,
            agent.GuardAttached,
            agent.Permissions.ToList(),
            agent.PathJailPatterns.ToList(),
            nextRegexes,
            commitUiChanges: () => agent.ShellRegexPatterns.Remove(pattern));
    }

    public Task<(bool Ok, AgentConfig? CreatedAgent, string? Error)> TryAddAgentToSelectedWorkspaceAsync(string agentName)
    {
        return RunGuardedAsync<(bool Ok, AgentConfig? CreatedAgent, string? Error)>(async () =>
        {
            if (SelectedWorkspace is null)
            {
                return (false, null, "Select a project workspace first.");
            }

            var trimmedName = (agentName ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(trimmedName))
            {
                return (false, null, "Agent profile name is required.");
            }

            if (SelectedWorkspace.Agents.Any(a => string.Equals(a.Name, trimmedName, StringComparison.OrdinalIgnoreCase)))
            {
                return (false, null, "An agent with this name already exists in this project.");
            }

            AgentConfig agent;
            if (_pipeClient is { IsConnected: true })
            {
                var response = await _pipeClient.AddAgentAsync(
                    new AgentAddRequest(SelectedWorkspace.Id, trimmedName)).ConfigureAwait(true);

                if (!response.Ok || response.Agent is null)
                {
                    return (false, null, response.Error ?? "Failed to add agent profile.");
                }

                agent = FromDto(response.Agent);
            }
            else
            {
                agent = CreateDefaultAgent(
                    SelectedWorkspace.Id,
                    SelectedWorkspace.Name,
                    SelectedWorkspace.Path,
                    trimmedName,
                    guardEnabled: true,
                    SelectedWorkspace.BasicRules);
            }

            SelectedWorkspace.Agents.Add(agent);
            SaveWorkspaceLocal(SelectedWorkspace);
            SelectedAgent = agent;
            OnPropertyChanged(nameof(AllAgents));
            OnPropertyChanged(nameof(SelectedAgentCanDelete));
            return (true, agent, null);
        }, "add agent profile");
    }

    public Task<(bool Ok, string? Error)> TryDeleteSelectedAgentAsync()
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            if (SelectedWorkspace is null || SelectedAgent is null)
            {
                return (false, "No agent selected.");
            }

            var workspace = SelectedWorkspace;
            var target = SelectedAgent;

            if (_pipeClient is { IsConnected: true })
            {
                var ack = await _pipeClient.DeleteAgentAsync(
                    new AgentDeleteRequest(workspace.Id, target.Id)).ConfigureAwait(true);

                if (!ack.Ok)
                {
                    return (false, ack.Message ?? "Failed to delete agent profile.");
                }
            }

            workspace.Agents.Remove(target);
            SaveWorkspaceLocal(workspace);
            SelectedRunningAgent = null;
            SelectedAgent = null;
            OnPropertyChanged(nameof(AllAgents));
            OnPropertyChanged(nameof(SelectedAgentCanDelete));
            return (true, null);
        }, "delete agent profile");
    }

    public Task<(bool Ok, string? Error)> TryDeleteWorkspaceAsync(ProjectWorkspace workspace)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            if (_pipeClient is { IsConnected: true })
            {
                var ack = await _pipeClient.DeleteWorkspaceAsync(
                    new WorkspaceDeleteRequest(workspace.Id)).ConfigureAwait(true);

                bool missingOnBackend = !ack.Ok &&
                    !string.IsNullOrWhiteSpace(ack.Message) &&
                    ack.Message.Contains("not found", StringComparison.OrdinalIgnoreCase);

                if (!ack.Ok && !missingOnBackend)
                {
                    return (false, ack.Message ?? "Failed to delete workspace.");
                }
            }

            for (int i = Workspaces.Count - 1; i >= 0; i--)
            {
                if (string.Equals(Workspaces[i].Id, workspace.Id, StringComparison.OrdinalIgnoreCase))
                {
                    Workspaces.RemoveAt(i);
                }
            }

            if (_pipeClient is not { IsConnected: true })
            {
                try
                {
                    _guardrailStore.DeleteProject(workspace.Id);
                }
                catch (Exception ex)
                {
                    AegisClientLogger.Warn("MainViewModel", "Error deleting local workspace cache.", ex);
                }
            }

            FutureAccessService.RemoveFolderAccess(workspace.FutureAccessToken);

            var activeToRemove = ActiveProxies
                .Where(p => workspace.Agents.Any(a => a.Id == p.AgentId) ||
                            string.Equals(p.ProjectName, workspace.Name, StringComparison.OrdinalIgnoreCase))
                .ToList();
            foreach (var proxy in activeToRemove)
            {
                ActiveProxies.Remove(proxy);
            }

            SyncProjectCards();
            if (SelectedWorkspace is not null &&
                string.Equals(SelectedWorkspace.Id, workspace.Id, StringComparison.OrdinalIgnoreCase))
            {
                CloseWorkspaceToOverview();
            }

            RaiseDashboardComputedProperties();
            OnPropertyChanged(nameof(AllAgents));
            OnPropertyChanged(nameof(ActiveProxiesHeading));
            return (true, null);
        }, "delete workspace");
    }

    public Task<(bool Ok, string? Error)> TryRegisterFolderAsync(string name, string path, string initialAgentName)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            var trimmedName = (name ?? string.Empty).Trim();
            var trimmedPath = (path ?? string.Empty).Trim();
            var trimmedAgent = (initialAgentName ?? string.Empty).Trim();

            if (string.IsNullOrEmpty(trimmedName))
            {
                return (false, "Project name is required.");
            }

            if (string.IsNullOrEmpty(trimmedPath) || string.Equals(trimmedPath, @"C:\Projects\", StringComparison.OrdinalIgnoreCase))
            {
                return (false, @"Enter a valid workspace directory path (e.g. C:\Projects\BillingWorker).");
            }

            var normalizedCandidate = PolicyEngine.NormalizeWindowsPath(trimmedPath);
            if (Workspaces.Any(w => PolicyEngine.NormalizeWindowsPath(w.Path) == normalizedCandidate))
            {
                return (false, "This workspace folder is already registered.");
            }

            var tempTokenId = $"ws-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";
            var futureToken = await FutureAccessService.RegisterFolderAccessAsync(tempTokenId, trimmedPath).ConfigureAwait(true);

            ProjectWorkspace workspace;
            AgentConfig? agent = null;

            if (_pipeClient is { IsConnected: true })
            {
                var response = await _pipeClient.RegisterWorkspaceAsync(
                    new WorkspaceRegisterRequest(trimmedName, trimmedPath, trimmedAgent, futureToken)).ConfigureAwait(true);

                if (!response.Ok || response.Workspace is null)
                {
                    return (false, response.Error ?? "Daemon rejected workspace registration.");
                }

                workspace = FromDto(response.Workspace);
                agent = workspace.Agents.FirstOrDefault();
            }
            else
            {
                var basicRules = ToolActionMapper.CreateDefaultBasicRules();
                workspace = new ProjectWorkspace
                {
                    Id = tempTokenId,
                    Name = trimmedName,
                    Path = trimmedPath,
                    FutureAccessToken = futureToken,
                    IsGuardAttached = true,
                    BasicRules = basicRules
                };

                if (!string.IsNullOrEmpty(trimmedAgent))
                {
                    agent = CreateDefaultAgent(tempTokenId, trimmedName, trimmedPath, trimmedAgent, guardEnabled: true, basicRules);
                    workspace.Agents.Add(agent);
                }
            }

            workspace = UpsertWorkspaceInCollection(workspace);
            agent = agent is not null
                ? workspace.Agents.FirstOrDefault(a => string.Equals(a.Id, agent.Id, StringComparison.OrdinalIgnoreCase))
                    ?? workspace.Agents.FirstOrDefault()
                : workspace.Agents.FirstOrDefault();

            SyncProjectCards();
            SaveWorkspaceLocal(workspace);
            SelectWorkspace(workspace, agent);
            return (true, null);
        }, "register folder");
    }

    public Task<(bool Ok, string? Error)> KillAgentAsync(ActiveProxy proxy)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            if (_pipeClient is null || !_pipeClient.IsConnected)
            {
                return (false, "Daemon is offline; cannot terminate proxy process until connected.");
            }

            var ack = await _pipeClient.KillProxyAsync(new ProxyKillRequest(proxy.Id)).ConfigureAwait(true);
            if (!ack.Ok)
            {
                return (false, ack.Message ?? "Failed to terminate proxy process.");
            }

            ActiveProxies.Remove(proxy);
            var agent = AllAgents.FirstOrDefault(a => a.Id == proxy.AgentId);
            if (agent is not null)
            {
                agent.Connected = false;
            }

            RaiseDashboardComputedProperties();
            OnPropertyChanged(nameof(ActiveProxiesHeading));
            return (true, null);
        }, "kill agent proxy");
    }

    public Task<(bool Ok, string? Error)> RestartProxiesAsync()
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            if (_pipeClient is null || !_pipeClient.IsConnected)
            {
                return (false, "Daemon is offline; waiting for reconnection.");
            }

            var ack = await _pipeClient.RestartAllProxiesAsync().ConfigureAwait(true);
            if (!ack.Ok)
            {
                return (false, ack.Message ?? "Daemon did not acknowledge proxy restart.");
            }

            return (true, null);
        }, "restart proxies");
    }

    public bool SimulateToolCall(string agentId, string tool, string args)
    {
        var agent = AllAgents.FirstOrDefault(a => a.Id == agentId);
        if (agent is null) return false;

        var result = PolicyEngine.EvaluateToolCall(agent, tool, args, _sessionApprovedTools);
        if (result.RequiresPrompt)
        {
            var req = new PendingApprovalRequest
            {
                Id = $"sim-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}",
                ProjectName = agent.ProjectName,
                AgentName = agent.Name,
                Tool = tool,
                Arguments = args,
                TriggeredRule = $"{result.TriggeredRule} (Local Test Simulation)"
            };
            _localSimulatedApprovalIds.Add(req.Id);
            EnqueuePendingApproval(req);
            return true;
        }

        AppendTelemetryCall(new TelemetryCall
        {
            Id = $"call-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}",
            Timestamp = DateTime.Now.ToString("HH:mm:ss.fff"),
            Decision = result.Decision,
            AgentName = agent.Name,
            ProjectName = agent.ProjectName,
            Tool = tool,
            Arguments = args,
            TriggeredRule = result.TriggeredRule,
            ArgumentLabel = result.ArgumentLabel,
            RelativeTimeLabel = "just now"
        });
        return false;
    }

    public Task<(bool Ok, string? Error)> ResolvePendingApprovalAsync(string outcome, PendingApprovalRequest? request = null)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            var req = request ?? PendingApproval;
            if (req is null)
            {
                return (false, "No pending approval request is active.");
            }

            if (_localSimulatedApprovalIds.Remove(req.Id))
            {
                ResolveLocalSimulatedApproval(req, outcome);
                return (true, null);
            }

            if (_pipeClient is null || !_pipeClient.IsConnected)
            {
                return (false, "Daemon is offline; approval cannot be delivered right now.");
            }

            var ack = await _pipeClient.ResolveApprovalAsync(new ApprovalResolveRequest(req.Id, outcome)).ConfigureAwait(true);
            if (!ack.Ok)
            {
                return (false, ack.Message ?? "Failed to resolve approval with daemon.");
            }

            if (outcome == "session")
            {
                var targetAgent = AllAgents.FirstOrDefault(
                    a => a.Name == req.AgentName && a.ProjectName == req.ProjectName);
                if (targetAgent is not null)
                {
                    _sessionApprovedTools.Add($"{targetAgent.Id}:{req.Tool}");
                }
            }

            RemovePendingApprovalById(req.Id);
            return (true, null);
        }, "resolve pending approval");
    }

    public void AppendTelemetryCall(TelemetryCall call)
    {
        AllTelemetryCalls.Insert(0, call);
        RecentEvents.Insert(0, call);
        if (AllTelemetryCalls.Count > 500)
        {
            AllTelemetryCalls.RemoveAt(AllTelemetryCalls.Count - 1);
        }
        if (RecentEvents.Count > 50)
        {
            RecentEvents.RemoveAt(RecentEvents.Count - 1);
        }

        if (call.Decision == TelemetryDecision.Blocked)
            _sessionBlockedDelta++;
        else
            _sessionAllowedDelta++;

        if (PolicyEngine.MatchesTelemetryFilter(call, TelemetryFilter, SearchQuery))
        {
            FilteredTelemetryCalls.Insert(0, call);
            if (FilteredTelemetryCalls.Count > 200)
            {
                FilteredTelemetryCalls.RemoveAt(FilteredTelemetryCalls.Count - 1);
            }
        }

        SelectedCall = call;
        RaiseDashboardComputedProperties();
    }

    public void RefreshFilteredTelemetry()
    {
        var items = PolicyEngine.FilterTelemetryCalls(AllTelemetryCalls, TelemetryFilter, SearchQuery).ToList();
        FilteredTelemetryCalls.Clear();
        foreach (var item in items)
            FilteredTelemetryCalls.Add(item);
    }

    private async Task SetUserPipeEnabledAsync(bool enabled)
    {
        if (_pipeClient is null)
        {
            return;
        }

        try
        {
            if (enabled)
            {
                ClearError();
                var normalized = PipeEndpointHelper.NormalizeEndpoint(PipeEndpoint);
                if (!string.Equals(PipeEndpoint, normalized, StringComparison.Ordinal))
                {
                    PostToUi(() => PipeEndpoint = normalized);
                }

                await _pipeClient.ReconnectAsync(normalized).ConfigureAwait(false);
            }
            else
            {
                await _pipeClient.PauseAsync().ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", "Error toggling Named Pipe connection state.", ex);
            PostToUi(() => PipeConnected = _pipeClient.IsConnected);
            ReportNonFatalError($"Failed changing pipe state: {ex.Message}");
        }
    }

    private void OnPipeConnectionStateChanged(bool connected, string statusMessage)
    {
        PostToUi(() =>
        {
            _isApplyingInternalPipeState = true;
            try
            {
                _connectionStatusText = statusMessage;
                OnPropertyChanged(nameof(PipeStatusText));
                PipeConnected = connected;

                if (connected)
                {
                    ClearError();
                    if (_daemonLifecycle is not null)
                    {
                        DaemonOwnershipText = _daemonLifecycle.IsExternallyManaged
                            ? "External / Windows Service"
                            : _daemonLifecycle.OwnedPid is int pid
                                ? $"App-Managed (PID {pid})"
                                : "Connected";
                    }
                    else
                    {
                        DaemonOwnershipText = "Connected";
                    }

                    _ = RefreshCliExecutionModeAsync();
                }
                else
                {
                    DaemonOwnershipText = PipeEnabled ? "Offline / Reconnecting" : "Paused by user";
                }
            }
            finally
            {
                _isApplyingInternalPipeState = false;
            }
        });
    }

    private void OnPipeNonFatalError(string message)
    {
        ReportNonFatalError(message);
    }

    private void OnPipeSnapshotReceived(StateSnapshotDto snapshot)
    {
        PostToUi(() => ApplyStateSnapshot(snapshot));
    }

    private void OnPipeTelemetryAppended(TelemetryCallDto dto)
    {
        PostToUi(() =>
        {
            var call = FromDto(dto);
            if (!AllTelemetryCalls.Any(c => string.Equals(c.Id, call.Id, StringComparison.Ordinal)))
            {
                AppendTelemetryCall(call);
                foreach (var live in DetectedAgents)
                {
                    if ((!string.IsNullOrWhiteSpace(dto.AgentId) &&
                         string.Equals(live.MatchedAgentId, dto.AgentId, StringComparison.OrdinalIgnoreCase)) ||
                        string.Equals(live.MatchedWorkspaceId, dto.WorkspaceId, StringComparison.OrdinalIgnoreCase))
                    {
                        live.ActiveToolCount++;
                    }
                }
            }
        });
    }

    private void OnPipeApprovalRequested(PendingApprovalDto dto)
    {
        PostToUi(() =>
        {
            EnqueuePendingApproval(FromDto(dto));
        });
    }

    private void OnPipeApprovalResolved(ApprovalResolvedEvent evt)
    {
        PostToUi(() =>
        {
            RemovePendingApprovalById(evt.RequestId);
        });
    }

    private void OnPipeProxiesUpdated(ProxyListEvent evt)
    {
        PostToUi(() => ApplyActiveProxies(evt.ActiveProxies));
    }

    private void OnPipeAgentStarted(DetectedAgentDeltaEvent evt)
    {
        PostToUi(() => ApplyAgentStarted(evt.Agent));
    }

    private void OnPipeAgentUpdated(DetectedAgentDeltaEvent evt)
    {
        PostToUi(() => ApplyAgentUpdated(evt.Agent));
    }

    private void OnPipeAgentExited(AgentExitedEvent evt)
    {
        PostToUi(() => ApplyAgentExited(evt));
    }

    private void OnPipeProjectRulesUpdated(ProjectRulesUpdatedEvent evt)
    {
        PostToUi(() => ApplyProjectRulesUpdated(evt.Workspace));
    }

    private void OnPipeCliExecutionModeChanged(CliExecutionModeStateDto state)
    {
        PostToUi(() => ApplyCliExecutionModeState(state));
    }

    private readonly HashSet<string> _notifiedCliRequestIds = new(StringComparer.Ordinal);

    private static CliApprovalPromptDto NormalizeCliPrompt(CliApprovalPromptDto prompt)
    {
        var path = !string.IsNullOrWhiteSpace(prompt.ProjectPath)
            ? prompt.ProjectPath
            : prompt.WorkingDirectory;
        var projectName = !string.IsNullOrWhiteSpace(prompt.ProjectName)
            ? prompt.ProjectName
            : !string.IsNullOrWhiteSpace(path)
                ? Path.GetFileName(path!.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
                : "System-Wide";
        if (string.IsNullOrWhiteSpace(projectName))
        {
            projectName = !string.IsNullOrWhiteSpace(path) ? path : "System-Wide";
        }

        return prompt with
        {
            ProjectName = projectName,
            ProjectPath = path ?? "System-Wide / Unattributed Folder",
            WorkingDirectory = path ?? "System-Wide / Unattributed Folder",
            TerminalHost = !string.IsNullOrWhiteSpace(prompt.TerminalHost) ? prompt.TerminalHost : prompt.ShellProcess ?? "Terminal",
            ShellProcess = !string.IsNullOrWhiteSpace(prompt.ShellProcess) ? prompt.ShellProcess : "Shell",
            CommandLine = !string.IsNullOrWhiteSpace(prompt.CommandLine) ? prompt.CommandLine : prompt.ProcessName
        };
    }

    private void OnPipeCliApprovalRequested(CliApprovalPromptDto prompt)
    {
        var normalized = NormalizeCliPrompt(prompt);
        PostToUi(() =>
        {
            bool isNew = EnqueuePendingCliApproval(normalized);
            if (isNew && _notifiedCliRequestIds.Add(normalized.RequestId))
            {
                _notificationService?.ShowCliApprovalNotification(normalized);
            }
        });
    }

    private void OnPipeCliApprovalResolved(CliApprovalResolvedEvent evt)
    {
        _notificationService?.RemoveCliApprovalNotification(evt.RequestId);
        PostToUi(() =>
        {
            _notifiedCliRequestIds.Remove(evt.RequestId);
            RemovePendingCliApprovalById(evt.RequestId);
        });
    }

    public async Task RefreshCliExecutionModeAsync(CancellationToken ct = default)
    {
        if (_pipeClient is not { IsConnected: true })
        {
            return;
        }

        try
        {
            var state = await _pipeClient.GetCliExecutionModeAsync(ct).ConfigureAwait(false);
            PostToUi(() => ApplyCliExecutionModeState(state));
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or InvalidDataException)
        {
            AegisClientLogger.Info("MainViewModel", $"Skipped CLI guard state refresh: {ex.Message}");
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", "Error refreshing CLI execution guard mode.", ex);
        }
    }

    private void OnToastCliApprovalDecisionSubmitted(string requestId, bool allow)
    {
        _ = Task.Run(async () =>
        {
            var (ok, err) = await DecideCliApprovalAsync(requestId, allow).ConfigureAwait(false);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                PostToUi(() => ReportNonFatalError(err));
            }
        });
    }

    public async Task<(bool Ok, string? Error)> SetCliExecutionModeAsync(CliExecutionMode mode, CancellationToken ct = default)
    {
        if (_pipeClient is not { IsConnected: true })
        {
            return (false, "Cannot change Block Agents policy while daemon pipe is disconnected.");
        }

        try
        {
            var state = await _pipeClient.SetCliExecutionModeAsync(mode, ct).ConfigureAwait(false);
            PostToUi(() => ApplyCliExecutionModeState(state));
            return (true, null);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", $"Failed updating CLI execution mode to {mode}.", ex);
            return (false, $"Failed updating Block Agents policy: {ex.Message}");
        }
    }

    public async Task<(bool Ok, string? Error)> DecideCliApprovalAsync(string requestId, bool allow, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return (false, "Approval RequestId is required.");
        }

        if (_pipeClient is not { IsConnected: true })
        {
            return (false, "Cannot submit CLI approval decision while daemon pipe is disconnected.");
        }

        try
        {
            var ack = await _pipeClient.DecideCliApprovalAsync(new CliApprovalDecisionRequest(requestId, allow), ct).ConfigureAwait(false);
            if (ack.Ok)
            {
                _notificationService?.RemoveCliApprovalNotification(requestId);
                PostToUi(() => RemovePendingCliApprovalById(requestId));
                return (true, null);
            }

            return (false, ack.Message ?? "Failed processing CLI approval decision.");
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", $"Failed submitting CLI decision for {requestId}.", ex);
            return (false, $"Failed submitting CLI approval decision: {ex.Message}");
        }
    }

    private void ApplyCliExecutionModeState(CliExecutionModeStateDto state)
    {
        CliExecutionMode = state.Mode;
        OnPropertyChanged(nameof(CliGuardModeLabel));
        OnPropertyChanged(nameof(BlockAgentsButtonText));
        OnPropertyChanged(nameof(IsCliModeAllow));
        OnPropertyChanged(nameof(IsCliModeAskUser));
        OnPropertyChanged(nameof(IsCliModeBlock));

        var incomingIds = state.PendingApprovals
            .Select(p => p.RequestId)
            .ToHashSet(StringComparer.Ordinal);

        for (int i = PendingCliApprovals.Count - 1; i >= 0; i--)
        {
            if (!incomingIds.Contains(PendingCliApprovals[i].RequestId))
            {
                _notificationService?.RemoveCliApprovalNotification(PendingCliApprovals[i].RequestId);
                PendingCliApprovals.RemoveAt(i);
            }
        }

        foreach (var prompt in state.PendingApprovals)
        {
            var normalized = NormalizeCliPrompt(prompt);
            bool isNew = EnqueuePendingCliApproval(normalized);
            if (isNew && _notifiedCliRequestIds.Add(normalized.RequestId))
            {
                _notificationService?.ShowCliApprovalNotification(normalized);
            }
        }

        OnPropertyChanged(nameof(HasPendingCliApprovals));
        OnPropertyChanged(nameof(PendingCliBannerHeader));
    }

    private bool EnqueuePendingCliApproval(CliApprovalPromptDto prompt)
    {
        var normalized = NormalizeCliPrompt(prompt);
        int existingIndex = -1;
        for (int i = 0; i < PendingCliApprovals.Count; i++)
        {
            if (string.Equals(PendingCliApprovals[i].RequestId, normalized.RequestId, StringComparison.Ordinal))
            {
                existingIndex = i;
                break;
            }
        }

        bool isNew = existingIndex < 0;
        if (existingIndex >= 0)
        {
            PendingCliApprovals[existingIndex] = normalized;
        }
        else
        {
            PendingCliApprovals.Add(normalized);
        }

        OnPropertyChanged(nameof(HasPendingCliApprovals));
        OnPropertyChanged(nameof(PendingCliBannerHeader));
        return isNew;
    }

    private void RemovePendingCliApprovalById(string requestId)
    {
        _notifiedCliRequestIds.Remove(requestId);
        for (int i = PendingCliApprovals.Count - 1; i >= 0; i--)
        {
            if (string.Equals(PendingCliApprovals[i].RequestId, requestId, StringComparison.Ordinal))
            {
                PendingCliApprovals.RemoveAt(i);
            }
        }

        OnPropertyChanged(nameof(HasPendingCliApprovals));
        OnPropertyChanged(nameof(PendingCliBannerHeader));
    }

    public async Task RefreshDetectedAgentsAsync(bool forceScan = false, CancellationToken ct = default)
    {
        if (_pipeClient is not { IsConnected: true })
        {
            return;
        }

        try
        {
            var snapshot = await _pipeClient.ListDetectedAgentsAsync(forceScan, ct).ConfigureAwait(true);
            PostToUi(() => ApplyDetectedAgentsSnapshot(snapshot.Agents));
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or InvalidDataException)
        {
            AegisClientLogger.Info("MainViewModel", $"Skipped live agent snapshot refresh: {ex.Message}");
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", "Error refreshing detected agents snapshot.", ex);
        }
    }

    public Task<(bool Ok, string? Error)> GuardLiveAgentAsync(AgentItemViewModel agentItem, string? overrideWorkspacePath = null)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            if (_pipeClient is not { IsConnected: true })
            {
                return (false, "Connect to AegisX.Daemon before attaching guardrails.");
            }

            var targetPath = !string.IsNullOrWhiteSpace(overrideWorkspacePath)
                ? overrideWorkspacePath.Trim()
                : agentItem.WorkingDirectory?.Trim();

            if (string.IsNullOrWhiteSpace(targetPath))
            {
                return (false, $"'{agentItem.Name}' (PID {agentItem.Pid}) has no project folder path selected.");
            }

            var resp = await _pipeClient.GuardDetectedAgentAsync(
                new AgentGuardRequest(
                    DetectedAgentId: agentItem.Id,
                    WorkspacePath: targetPath)).ConfigureAwait(true);

            if (!resp.Ok || resp.Workspace is null)
            {
                return (false, resp.Error ?? "Failed attaching guardrails to detected agent.");
            }

            var ws = FromDto(resp.Workspace);
            var existing = UpsertWorkspaceInCollection(ws);
            SyncProjectCards();

            // Optimistically update the live row in place on UI thread before the next delta tick.
            agentItem.WorkingDirectory = existing.Path;
            agentItem.MatchedWorkspaceId = existing.Id;
            agentItem.MatchedWorkspaceName = existing.Name;
            agentItem.MatchedAgentId = existing.Agents.FirstOrDefault()?.Id ?? agentItem.MatchedAgentId;
            agentItem.IsGuarded = true;

            SelectWorkspace(existing, existing.Agents.FirstOrDefault());
            SyncSelectedWorkspaceRunningAgents();
            RaiseDashboardComputedProperties();
            OnPropertyChanged(nameof(AllAgents));
            _ = RefreshDetectedAgentsAsync(forceScan: true);
            return (true, null);
        }, "guard detected agent");
    }

    private void ApplyStateSnapshot(StateSnapshotDto snapshot)
    {
        ClearError();
        _serviceVersion = string.IsNullOrWhiteSpace(snapshot.ServiceVersion) ? "1.4.2" : snapshot.ServiceVersion;
        OnPropertyChanged(nameof(ServiceVersionText));

        var previousWorkspaceId = SelectedWorkspace?.Id;
        var previousAgentId = SelectedAgent?.Id;
        var previousCallId = SelectedCall?.Id;

        Workspaces.Clear();
        foreach (var wsDto in snapshot.Workspaces)
        {
            var ws = FromDto(wsDto);
            UpsertWorkspaceInCollection(ws);
        }

        if (previousWorkspaceId is not null)
        {
            var wsMatch = Workspaces.FirstOrDefault(w => string.Equals(w.Id, previousWorkspaceId, StringComparison.Ordinal));
            if (wsMatch is not null)
            {
                SelectedWorkspace = wsMatch;
                var candidate = previousAgentId is not null
                    ? wsMatch.Agents.FirstOrDefault(a => string.Equals(a.Id, previousAgentId, StringComparison.Ordinal))
                    : null;
                SelectedAgent = candidate;
            }
            else
            {
                SelectedRunningAgent = null;
                SelectedAgent = null;
                SelectedWorkspace = null;
            }
        }
        else
        {
            // Keep ProjectsOverview (State A) unselected across state snapshots.
            SelectedRunningAgent = null;
            SelectedAgent = null;
            SelectedWorkspace = null;
        }

        if (SelectedWorkspace is not null)
        {
            SyncSelectedWorkspaceBasicRules(SelectedWorkspace);
        }

        ApplyActiveProxies(snapshot.ActiveProxies);
        if (snapshot.DetectedAgents is not null)
        {
            ApplyDetectedAgentsSnapshot(snapshot.DetectedAgents);
        }
        else
        {
            _ = RefreshDetectedAgentsAsync();
        }

        SyncProjectCards();

        AllTelemetryCalls.Clear();
        RecentEvents.Clear();
        foreach (var callDto in snapshot.Telemetry)
        {
            var call = FromDto(callDto);
            AllTelemetryCalls.Add(call);
            if (RecentEvents.Count < 50)
            {
                RecentEvents.Add(call);
            }
        }

        if (previousCallId is not null)
        {
            SelectedCall = AllTelemetryCalls.FirstOrDefault(c => string.Equals(c.Id, previousCallId, StringComparison.Ordinal));
        }

        // Preserve any local simulator prompts while replacing daemon-backed queue items.
        var localSimOnly = PendingApprovals.Where(p => _localSimulatedApprovalIds.Contains(p.Id)).ToList();
        PendingApprovals.Clear();
        foreach (var item in localSimOnly)
        {
            PendingApprovals.Add(item);
        }
        foreach (var pendingDto in snapshot.PendingApprovals)
        {
            EnqueuePendingApproval(FromDto(pendingDto));
        }

        _allowed24hBase = snapshot.Kpis24h.Allowed24h;
        _blocked24hBase = snapshot.Kpis24h.Blocked24h;
        _sessionAllowedDelta = 0;
        _sessionBlockedDelta = 0;

        if (snapshot.CliExecutionModeState is not null)
        {
            ApplyCliExecutionModeState(snapshot.CliExecutionModeState);
        }

        RefreshFilteredTelemetry();
        RaiseDashboardComputedProperties();
        OnPropertyChanged(nameof(AllAgents));
        OnPropertyChanged(nameof(PendingApproval));
        OnPropertyChanged(nameof(HasPendingApproval));
        OnPropertyChanged(nameof(PendingApprovalButtonText));

        _ = RehydrateFutureAccessSafeAsync();
    }

    private void ApplyActiveProxies(IReadOnlyList<ActiveProxyDto> proxies)
    {
        ActiveProxies.Clear();
        var connectedAgentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dto in proxies)
        {
            ActiveProxies.Add(new ActiveProxy
            {
                Id = dto.Id,
                AgentId = dto.AgentId,
                AgentName = dto.AgentName,
                ProjectName = dto.ProjectName,
                Pid = dto.Pid,
                UptimeSeconds = dto.UptimeSeconds
            });
            connectedAgentIds.Add(dto.AgentId);
        }

        foreach (var agent in AllAgents)
        {
            agent.Connected = connectedAgentIds.Contains(agent.Id);
        }

        OnPropertyChanged(nameof(ActiveProxiesHeading));
        RaiseDashboardComputedProperties();
    }

    private static bool ShouldHideDetectedAgent(DetectedAgentDto dto) =>
        dto.IsMcpServer ||
        string.Equals(dto.AgentArchetype, "MCP Server", StringComparison.OrdinalIgnoreCase);

    private void ApplyDetectedAgentsSnapshot(IReadOnlyList<DetectedAgentDto> incoming)
    {
        var dedupedIncoming = incoming
            .Where(a => !ShouldHideDetectedAgent(a))
            .GroupBy(a => a.Pid)
            .Select(g => g.First())
            .ToList();
        var incomingByPid = dedupedIncoming.ToDictionary(a => a.Pid);
        var incomingIds = dedupedIncoming.Select(a => a.Id).ToHashSet(StringComparer.Ordinal);

        // Remove exited PIDs cleanly without clearing collection (zero UI flicker).
        for (int i = DetectedAgents.Count - 1; i >= 0; i--)
        {
            var cur = DetectedAgents[i];
            if (!incomingByPid.ContainsKey(cur.Pid) && !incomingIds.Contains(cur.Id))
            {
                DetectedAgents.RemoveAt(i);
            }
        }

        foreach (var dto in dedupedIncoming)
        {
            var existing = DetectedAgents.FirstOrDefault(a =>
                a.Pid == dto.Pid || string.Equals(a.Id, dto.Id, StringComparison.Ordinal));
            if (existing is not null)
            {
                UpdateAgentItemInPlace(existing, dto);
            }
            else
            {
                DetectedAgents.Add(FromDetectedDto(dto));
            }
        }

        RaiseLiveAgentsProperties();
    }

    private void ApplyAgentStarted(DetectedAgentDto dto)
    {
        if (ShouldHideDetectedAgent(dto))
        {
            return;
        }

        var existing = DetectedAgents.FirstOrDefault(a =>
            a.Pid == dto.Pid || string.Equals(a.Id, dto.Id, StringComparison.Ordinal));
        if (existing is not null)
        {
            UpdateAgentItemInPlace(existing, dto);
        }
        else
        {
            DetectedAgents.Insert(0, FromDetectedDto(dto));
        }

        RaiseLiveAgentsProperties();
    }

    private void ApplyAgentUpdated(DetectedAgentDto dto)
    {
        if (ShouldHideDetectedAgent(dto))
        {
            ApplyAgentExited(new AgentExitedEvent(dto.Pid, dto.Id, DateTimeOffset.UtcNow));
            return;
        }

        var existing = DetectedAgents.FirstOrDefault(a =>
            a.Pid == dto.Pid || string.Equals(a.Id, dto.Id, StringComparison.Ordinal));
        if (existing is not null)
        {
            UpdateAgentItemInPlace(existing, dto);
        }
        else
        {
            DetectedAgents.Insert(0, FromDetectedDto(dto));
        }

        RaiseLiveAgentsProperties();
    }

    private void ApplyAgentExited(AgentExitedEvent evt)
    {
        for (int i = DetectedAgents.Count - 1; i >= 0; i--)
        {
            var item = DetectedAgents[i];
            if (item.Pid == evt.Pid || string.Equals(item.Id, evt.AgentId, StringComparison.Ordinal))
            {
                DetectedAgents.RemoveAt(i);
            }
        }

        RaiseLiveAgentsProperties();
    }

    private void RaiseLiveAgentsProperties()
    {
        SyncFilteredDetectedAgents();
        SyncSelectedWorkspaceRunningAgents();
        SyncProjectCards();
        RaiseAgentFilterProperties();
        OnPropertyChanged(nameof(LiveAgentCount));
        OnPropertyChanged(nameof(LiveAgentsHeading));
        RaiseDashboardComputedProperties();
    }

    private void RaiseAgentFilterProperties()
    {
        OnPropertyChanged(nameof(AgentFilterAllLabel));
        OnPropertyChanged(nameof(AgentFilterIdeLabel));
        OnPropertyChanged(nameof(AgentFilterAppLabel));
        OnPropertyChanged(nameof(AgentFilterCliLabel));
        OnPropertyChanged(nameof(HasFilteredDetectedAgents));
        OnPropertyChanged(nameof(ShowNoMatchingFilteredAgentsEmptyState));
    }

    private void SyncFilteredDetectedAgents()
    {
        var expected = string.Equals(_selectedAgentArchetypeFilter, "All", StringComparison.OrdinalIgnoreCase)
            ? DetectedAgents.ToList()
            : DetectedAgents.Where(a => string.Equals(a.AgentArchetype, _selectedAgentArchetypeFilter, StringComparison.OrdinalIgnoreCase)).ToList();

        var expectedPids = expected.Select(a => a.Pid).ToHashSet();
        for (int i = FilteredDetectedAgents.Count - 1; i >= 0; i--)
        {
            if (!expectedPids.Contains(FilteredDetectedAgents[i].Pid))
            {
                FilteredDetectedAgents.RemoveAt(i);
            }
        }

        for (int targetIndex = 0; targetIndex < expected.Count; targetIndex++)
        {
            var item = expected[targetIndex];
            if (targetIndex < FilteredDetectedAgents.Count &&
                ReferenceEquals(FilteredDetectedAgents[targetIndex], item))
            {
                continue;
            }

            int currentIndex = FilteredDetectedAgents.IndexOf(item);
            if (currentIndex >= 0)
            {
                FilteredDetectedAgents.RemoveAt(currentIndex);
            }

            int insertIndex = Math.Clamp(targetIndex, 0, FilteredDetectedAgents.Count);
            FilteredDetectedAgents.Insert(insertIndex, item);
        }
    }

    private void SyncSelectedWorkspaceRunningAgents()
    {
        var selectedWs = SelectedWorkspace;
        if (selectedWs is null)
        {
            if (SelectedWorkspaceRunningAgents.Count > 0)
            {
                SelectedWorkspaceRunningAgents.Clear();
            }
            OnPropertyChanged(nameof(HasSelectedWorkspaceRunningAgents));
            OnPropertyChanged(nameof(SelectedWorkspaceRunningAgentsHeading));
            return;
        }

        var normWs = PolicyEngine.NormalizeWindowsPath(selectedWs.Path);
        var matching = DetectedAgents.Where(a =>
            string.Equals(a.MatchedWorkspaceId, selectedWs.Id, StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrWhiteSpace(a.WorkingDirectory) &&
             PolicyEngine.NormalizeWindowsPath(a.WorkingDirectory) is var normDir &&
             (string.Equals(normDir, normWs, StringComparison.Ordinal) ||
              normDir.StartsWith($"{normWs}\\", StringComparison.Ordinal))))
            .ToList();

        var matchPids = matching.Select(m => m.Pid).ToHashSet();
        for (int i = SelectedWorkspaceRunningAgents.Count - 1; i >= 0; i--)
        {
            if (!matchPids.Contains(SelectedWorkspaceRunningAgents[i].Pid))
            {
                SelectedWorkspaceRunningAgents.RemoveAt(i);
            }
        }

        var existingPids = SelectedWorkspaceRunningAgents.Select(x => x.Pid).ToHashSet();
        foreach (var item in matching)
        {
            if (!existingPids.Contains(item.Pid))
            {
                SelectedWorkspaceRunningAgents.Add(item);
            }
        }

        if (SelectedWorkspace is not null)
        {
            if (SelectedAgent is not null)
            {
                var matchedLive = ResolveMatchingLiveAgent(SelectedWorkspace, SelectedAgent);
                if (matchedLive is null)
                {
                    SelectedRunningAgent = null;
                    SelectedAgent = null;
                }
                else
                {
                    SelectedRunningAgent = matchedLive;
                    OnPropertyChanged(nameof(CanConfigureLiveAgent));
                    OnPropertyChanged(nameof(ShowNoLiveAgentSelectedBanner));
                    RaiseProjectNavigationProperties();
                }
            }
            else
            {
                OnPropertyChanged(nameof(CanConfigureLiveAgent));
                OnPropertyChanged(nameof(ShowNoLiveAgentSelectedBanner));
                RaiseProjectNavigationProperties();
            }
        }

        OnPropertyChanged(nameof(HasSelectedWorkspaceRunningAgents));
        OnPropertyChanged(nameof(SelectedWorkspaceRunningAgentsHeading));
    }

    private ProjectWorkspace UpsertWorkspaceInCollection(ProjectWorkspace incoming)
    {
        var normalizedIncomingPath = PolicyEngine.NormalizeWindowsPath(incoming.Path);
        var existing = Workspaces.FirstOrDefault(w =>
            string.Equals(w.Id, incoming.Id, StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrEmpty(normalizedIncomingPath) &&
             string.Equals(PolicyEngine.NormalizeWindowsPath(w.Path), normalizedIncomingPath, StringComparison.Ordinal)));

        if (existing is not null)
        {
            ApplyPersistedWorkspaceGuardrails(existing, incoming);
            return existing;
        }

        AttachWorkspaceListeners(incoming);
        Workspaces.Add(incoming);
        return incoming;
    }

    private void ApplyProjectRulesUpdated(WorkspaceDto dto)
    {
        var updatedWs = FromDto(dto);
        var normalizedIncomingPath = PolicyEngine.NormalizeWindowsPath(updatedWs.Path);
        bool hadExisting = Workspaces.Any(w =>
            string.Equals(w.Id, updatedWs.Id, StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrEmpty(normalizedIncomingPath) &&
             string.Equals(PolicyEngine.NormalizeWindowsPath(w.Path), normalizedIncomingPath, StringComparison.Ordinal)));

        var targetWs = UpsertWorkspaceInCollection(updatedWs);
        if (hadExisting && SelectedWorkspace is not null &&
            string.Equals(SelectedWorkspace.Id, targetWs.Id, StringComparison.OrdinalIgnoreCase))
        {
            var prevAgentId = SelectedAgent?.Id;
            SyncSelectedWorkspaceBasicRules(targetWs);
            var rematch = prevAgentId is not null
                ? targetWs.Agents.FirstOrDefault(a => string.Equals(a.Id, prevAgentId, StringComparison.OrdinalIgnoreCase))
                : null;
            var liveMatch = rematch is not null ? ResolveMatchingLiveAgent(targetWs, rematch) : null;
            SelectedRunningAgent = liveMatch;
            SelectedAgent = liveMatch is not null ? rematch : null;
            OnPropertyChanged(nameof(SelectedWorkspaceGuardAttached));
            OnPropertyChanged(nameof(SelectedWorkspaceGuardDetached));
            OnPropertyChanged(nameof(SelectedWorkspaceGuardLabel));
            RaiseProjectNavigationProperties();
        }

        SyncProjectCards();
        RaiseDashboardComputedProperties();
        OnPropertyChanged(nameof(AllAgents));
    }

    private AgentItemViewModel? ResolveMatchingLiveAgent(ProjectWorkspace workspace, AgentConfig agent)
    {
        var normWs = PolicyEngine.NormalizeWindowsPath(workspace.Path);
        return DetectedAgents.FirstOrDefault(live =>
            (string.Equals(live.MatchedWorkspaceId, workspace.Id, StringComparison.OrdinalIgnoreCase) ||
             (!string.IsNullOrWhiteSpace(live.WorkingDirectory) &&
              PolicyEngine.NormalizeWindowsPath(live.WorkingDirectory) is var normDir &&
              (string.Equals(normDir, normWs, StringComparison.Ordinal) ||
               normDir.StartsWith($"{normWs}\\", StringComparison.Ordinal)))) &&
            (string.Equals(live.MatchedAgentId, agent.Id, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(live.Name, agent.Name, StringComparison.OrdinalIgnoreCase)));
    }

    private bool IsAgentCurrentlyRunningInWorkspace(ProjectWorkspace workspace, AgentConfig agent) =>
        ResolveMatchingLiveAgent(workspace, agent) is not null;

    private int CountLiveAgentsInWorkspace(ProjectWorkspace workspace)
    {
        var normWs = PolicyEngine.NormalizeWindowsPath(workspace.Path);
        return DetectedAgents.Count(live =>
            string.Equals(live.MatchedWorkspaceId, workspace.Id, StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrWhiteSpace(live.WorkingDirectory) &&
             PolicyEngine.NormalizeWindowsPath(live.WorkingDirectory) is var normDir &&
             (string.Equals(normDir, normWs, StringComparison.Ordinal) ||
              normDir.StartsWith($"{normWs}\\", StringComparison.Ordinal))));
    }

    private void SyncProjectCards()
    {
        var expectedWorkspaces = new List<ProjectWorkspace>(Workspaces.Count);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var ws in Workspaces)
        {
            if (seenIds.Add(ws.Id))
            {
                expectedWorkspaces.Add(ws);
            }
        }

        for (int i = ProjectCards.Count - 1; i >= 0; i--)
        {
            if (!seenIds.Contains(ProjectCards[i].Workspace.Id))
            {
                ProjectCards.RemoveAt(i);
            }
        }

        for (int targetIdx = 0; targetIdx < expectedWorkspaces.Count; targetIdx++)
        {
            var ws = expectedWorkspaces[targetIdx];
            int liveCount = CountLiveAgentsInWorkspace(ws);

            int currentIdx = -1;
            ProjectOverviewCardItem? existing = null;
            for (int i = 0; i < ProjectCards.Count; i++)
            {
                if (string.Equals(ProjectCards[i].Workspace.Id, ws.Id, StringComparison.OrdinalIgnoreCase))
                {
                    currentIdx = i;
                    existing = ProjectCards[i];
                    break;
                }
            }

            if (existing is not null)
            {
                existing.Workspace = ws;
                existing.Name = ws.Name;
                existing.Path = ws.Path;
                existing.IsGuardAttached = ws.IsGuardAttached;
                existing.LiveAgentCount = liveCount;

                if (currentIdx != targetIdx)
                {
                    ProjectCards.RemoveAt(currentIdx);
                    int insertIdx = Math.Clamp(targetIdx, 0, ProjectCards.Count);
                    ProjectCards.Insert(insertIdx, existing);
                }
            }
            else
            {
                int insertIdx = Math.Clamp(targetIdx, 0, ProjectCards.Count);
                ProjectCards.Insert(insertIdx, new ProjectOverviewCardItem
                {
                    Workspace = ws,
                    Name = ws.Name,
                    Path = ws.Path,
                    IsGuardAttached = ws.IsGuardAttached,
                    LiveAgentCount = liveCount
                });
            }
        }
    }

    private void SyncSelectedWorkspaceBasicRules(ProjectWorkspace? workspace)
    {
        SelectedWorkspaceBasicRules.Clear();
        if (workspace is null)
        {
            return;
        }

        foreach (var rule in ToolActionMapper.NormalizeBasicRules(workspace.BasicRules))
        {
            SelectedWorkspaceBasicRules.Add(rule);
        }
    }

    private static string MapSourceTypeLabel(AgentSourceType sourceType) => sourceType switch
    {
        AgentSourceType.CLI => "CLI",
        AgentSourceType.IDE => "IDE",
        AgentSourceType.LocalModel => "Local LLM",
        AgentSourceType.CloudAgent => "Cloud Script",
        _ => "CLI"
    };

    private static string ResolveArchetype(DetectedAgentDto dto)
    {
        if (!string.IsNullOrWhiteSpace(dto.AgentArchetype))
        {
            return dto.AgentArchetype;
        }

        return dto.SourceType switch
        {
            AgentSourceType.IDE => "Agentic IDE",
            _ => "Agentic CLI"
        };
    }

    private static AgentItemViewModel FromDetectedDto(DetectedAgentDto dto) => new()
    {
        Id = dto.Id,
        Pid = dto.Pid,
        ProcessName = dto.ProcessName,
        Name = dto.Name,
        SourceType = MapSourceTypeLabel(dto.SourceType),
        AgentArchetype = ResolveArchetype(dto),
        ProviderOrPort = !string.IsNullOrWhiteSpace(dto.ProviderOrPort)
            ? dto.ProviderOrPort
            : dto.CloudProvider ?? dto.LocalRuntime ?? string.Empty,
        WorkingDirectory = dto.ProjectPath ?? dto.WorkingDirectory ?? string.Empty,
        MatchedWorkspaceId = dto.MatchedWorkspaceId,
        MatchedWorkspaceName = dto.MatchedWorkspaceName,
        ProjectName = dto.ProjectName ?? string.Empty,
        ProjectPath = dto.ProjectPath ?? dto.WorkingDirectory ?? string.Empty,
        IsGuarded = dto.IsGuarded,
        ProtectionLabel = dto.IsGuarded ? "Guarded" : "Unguarded",
        ActiveToolCount = dto.ActiveToolCount,
        AttachedMcpCount = dto.AttachedMcpCount,
        AttachedMcpServersText = dto.AttachedMcpServers is { Count: > 0 }
            ? string.Join(", ", dto.AttachedMcpServers)
            : string.Empty,
        GuardedProxyId = dto.GuardedProxyId,
        MatchedAgentId = dto.MatchedAgentId,
        CommandLine = dto.CommandLine,
        TerminalHost = dto.TerminalHost,
        ShellProcess = dto.ShellProcess,
        ShellPid = dto.ShellPid,
        AttributionSource = dto.AttributionSource,
        HostAppName = dto.HostAppName,
        InnerTaskAgent = dto.InnerTaskAgent,
        ActiveTaskName = dto.ActiveTaskName
    };

    private static void UpdateAgentItemInPlace(AgentItemViewModel target, DetectedAgentDto dto)
    {
        target.Name = dto.Name;
        target.SourceType = MapSourceTypeLabel(dto.SourceType);
        target.AgentArchetype = ResolveArchetype(dto);
        target.ProviderOrPort = !string.IsNullOrWhiteSpace(dto.ProviderOrPort)
            ? dto.ProviderOrPort
            : dto.CloudProvider ?? dto.LocalRuntime ?? string.Empty;
        target.WorkingDirectory = dto.ProjectPath ?? dto.WorkingDirectory ?? string.Empty;
        target.MatchedWorkspaceId = dto.MatchedWorkspaceId;
        target.MatchedWorkspaceName = dto.MatchedWorkspaceName;
        target.ProjectName = dto.ProjectName ?? string.Empty;
        target.ProjectPath = dto.ProjectPath ?? dto.WorkingDirectory ?? string.Empty;
        target.IsGuarded = dto.IsGuarded;
        target.ProtectionLabel = dto.IsGuarded ? "Guarded" : "Unguarded";
        target.AttachedMcpCount = dto.AttachedMcpCount;
        target.AttachedMcpServersText = dto.AttachedMcpServers is { Count: > 0 }
            ? string.Join(", ", dto.AttachedMcpServers)
            : string.Empty;
        target.GuardedProxyId = dto.GuardedProxyId;
        target.MatchedAgentId = dto.MatchedAgentId;
        target.CommandLine = dto.CommandLine;
        target.TerminalHost = dto.TerminalHost;
        target.ShellProcess = dto.ShellProcess;
        target.ShellPid = dto.ShellPid;
        target.AttributionSource = dto.AttributionSource;
        target.HostAppName = dto.HostAppName;
        target.InnerTaskAgent = dto.InnerTaskAgent;
        target.ActiveTaskName = dto.ActiveTaskName;
        if (dto.ActiveToolCount > target.ActiveToolCount || target.ActiveToolCount == 0)
        {
            target.ActiveToolCount = dto.ActiveToolCount;
        }
    }

    private void EnqueuePendingApproval(PendingApprovalRequest req)
    {
        if (PendingApprovals.Any(p => string.Equals(p.Id, req.Id, StringComparison.Ordinal)))
        {
            return;
        }

        PendingApprovals.Add(req);
        OnPropertyChanged(nameof(PendingApproval));
        OnPropertyChanged(nameof(HasPendingApproval));
        OnPropertyChanged(nameof(PendingApprovalButtonText));
    }

    private void RemovePendingApprovalById(string requestId)
    {
        var match = PendingApprovals.FirstOrDefault(p => string.Equals(p.Id, requestId, StringComparison.Ordinal));
        if (match is not null)
        {
            PendingApprovals.Remove(match);
            OnPropertyChanged(nameof(PendingApproval));
            OnPropertyChanged(nameof(HasPendingApproval));
            OnPropertyChanged(nameof(PendingApprovalButtonText));
        }
    }

    private void ResolveLocalSimulatedApproval(PendingApprovalRequest req, string outcome)
    {
        if (outcome == "session")
        {
            var targetAgent = AllAgents.FirstOrDefault(
                a => a.Name == req.AgentName && a.ProjectName == req.ProjectName);
            if (targetAgent is not null)
                _sessionApprovedTools.Add($"{targetAgent.Id}:{req.Tool}");
        }

        bool isBlocked = outcome == "deny";
        AppendTelemetryCall(new TelemetryCall
        {
            Id = $"call-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}",
            Timestamp = DateTime.Now.ToString("HH:mm:ss.fff"),
            Decision = isBlocked ? TelemetryDecision.Blocked : TelemetryDecision.Approved,
            IsFromAskPrompt = !isBlocked,
            AgentName = req.AgentName,
            ProjectName = req.ProjectName,
            Tool = req.Tool,
            Arguments = req.Arguments,
            TriggeredRule = isBlocked
                ? "Interactive Approval Denied by Developer"
                : outcome == "session"
                    ? "Interactive Approval (Allowed for Session)"
                    : "Interactive Approval (Allowed Once by Developer)",
            ArgumentLabel = isBlocked ? "Denied Command Argument" : "Approved Command Argument",
            RelativeTimeLabel = "just now"
        });

        RemovePendingApprovalById(req.Id);
    }

    private void TriggerDaemonTelemetryQuery()
    {
        if (_pipeClient is not { IsConnected: true })
        {
            return;
        }

        _telemetrySearchCts?.Cancel();
        var cts = new CancellationTokenSource();
        _telemetrySearchCts = cts;
        var filter = TelemetryFilter;
        var query = SearchQuery;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(180, cts.Token).ConfigureAwait(false);
                var resp = await _pipeClient.QueryTelemetryAsync(
                    new TelemetryQueryRequest(filter, string.IsNullOrWhiteSpace(query) ? null : query, 200),
                    cts.Token).ConfigureAwait(false);

                if (cts.Token.IsCancellationRequested) return;

                PostToUi(() =>
                {
                    if (!string.Equals(query, SearchQuery, StringComparison.Ordinal) || filter != TelemetryFilter)
                    {
                        return;
                    }

                    _allowed24hBase = resp.Kpis24h.Allowed24h;
                    _blocked24hBase = resp.Kpis24h.Blocked24h;
                    _sessionAllowedDelta = 0;
                    _sessionBlockedDelta = 0;

                    FilteredTelemetryCalls.Clear();
                    foreach (var dto in resp.Calls)
                    {
                        FilteredTelemetryCalls.Add(FromDto(dto));
                    }

                    RaiseDashboardComputedProperties();
                });
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("MainViewModel", "Background telemetry query failed.", ex);
            }
        });
    }

    private Task<(bool Ok, string? Error)> UpdateSelectedAgentRulesRemoteOrLocalAsync(
        AgentConfig agent,
        bool guardAttached,
        List<ToolPermission> nextPermissions,
        List<string> nextPathPatterns,
        List<string> nextRegexPatterns,
        Action commitUiChanges)
    {
        return RunGuardedAsync<(bool Ok, string? Error)>(async () =>
        {
            if (_pipeClient is { IsConnected: true })
            {
                var req = new AgentUpdateRulesRequest(
                    AgentId: agent.Id,
                    GuardAttached: guardAttached,
                    Permissions: nextPermissions.Select(p => p.ToDto()).ToList(),
                    PathJailPatterns: nextPathPatterns,
                    ShellRegexPatterns: nextRegexPatterns);

                var ack = await _pipeClient.UpdateAgentRulesAsync(req).ConfigureAwait(true);
                if (!ack.Ok)
                {
                    return (false, ack.Message ?? "Daemon rejected rule update.");
                }
            }

            commitUiChanges();
            SaveWorkspaceLocal(SelectedWorkspace ?? Workspaces.FirstOrDefault(w => w.Id == agent.ProjectId));
            return (true, null);
        }, "update guardrail rules");
    }

    private async Task<TResult> RunGuardedAsync<TResult>(Func<Task<TResult>> action, string operationName)
    {
        Interlocked.Increment(ref _inFlightMutationCount);
        IsBusy = true;
        await _mutationLock.WaitAsync().ConfigureAwait(true);
        try
        {
            var result = await action().ConfigureAwait(true);

            if (result is ValueTuple<bool, string?> simple && !simple.Item1 && !string.IsNullOrWhiteSpace(simple.Item2))
            {
                ReportNonFatalError(simple.Item2);
            }
            else if (result is ValueTuple<bool, AgentConfig?, string?> agentTuple && !agentTuple.Item1 && !string.IsNullOrWhiteSpace(agentTuple.Item3))
            {
                ReportNonFatalError(agentTuple.Item3);
            }
            else
            {
                ClearError();
            }

            return result;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("MainViewModel", $"Failed to {operationName}.", ex);
            var err = $"Unable to {operationName}: {ex.Message}";
            ReportNonFatalError(err);

            if (typeof(TResult) == typeof((bool, string?)))
            {
                object errTuple = (false, (string?)err);
                return (TResult)errTuple;
            }
            if (typeof(TResult) == typeof((bool, AgentConfig?, string?)))
            {
                object errTuple = (false, (AgentConfig?)null, (string?)err);
                return (TResult)errTuple;
            }

            throw;
        }
        finally
        {
            try { _mutationLock.Release(); } catch { }
            if (Interlocked.Decrement(ref _inFlightMutationCount) <= 0)
            {
                IsBusy = false;
            }
        }
    }

    private void SaveWorkspaceLocal(ProjectWorkspace? workspace)
    {
        if (workspace is null)
        {
            return;
        }

        // Daemon owns %LOCALAPPDATA%\AegisX\guardrails while connected; writing from the UI would race or re-encrypt concurrently.
        if (_pipeClient is not { IsConnected: true })
        {
            try
            {
                _guardrailStore.SaveProject(workspace);
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("MainViewModel", $"Failed persisting local workspace cache for '{workspace.Id}'.", ex);
            }
        }

        OnPropertyChanged(nameof(SelectedWorkspaceGuardLabel));
        RaiseDashboardComputedProperties();
    }

    private async Task RehydrateFutureAccessSafeAsync()
    {
        try
        {
            List<ProjectWorkspace> snapshot = [];
            PostToUi(() => snapshot = Workspaces.ToList());

            foreach (var ws in snapshot)
            {
                if (string.IsNullOrWhiteSpace(ws.FutureAccessToken))
                {
                    var token = await FutureAccessService.RegisterFolderAccessAsync(ws.Id, ws.Path).ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(token))
                    {
                        PostToUi(() =>
                        {
                            ws.FutureAccessToken = token;
                            SaveWorkspaceLocal(ws);
                        });
                    }
                    continue;
                }

                _ = await FutureAccessService.ResolveFolderPathAsync(ws.FutureAccessToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainViewModel", "Error rehydrating FutureAccessList entries.", ex);
        }
    }

    private void PostToUi(Action action)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (_uiDispatcher is null || _uiDispatcher.HasThreadAccess)
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                AegisClientLogger.Error("MainViewModel", "UI action threw an exception.", ex);
            }
            return;
        }

        _uiDispatcher.TryEnqueue(() =>
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            try
            {
                action();
            }
            catch (Exception ex)
            {
                AegisClientLogger.Error("MainViewModel", "Dispatched UI action threw an exception.", ex);
            }
        });
    }

    private void AttachWorkspaceListeners(ProjectWorkspace ws)
    {
        ws.PropertyChanged += (_, _) =>
        {
            SyncProjectCards();
            RaiseDashboardComputedProperties();
        };
    }

    private static void ApplyPersistedWorkspaceGuardrails(ProjectWorkspace target, ProjectWorkspace source)
    {
        target.IsGuardAttached = source.IsGuardAttached;
        target.FutureAccessToken = source.FutureAccessToken;
        target.BasicRules.Clear();
        foreach (var basic in ToolActionMapper.NormalizeBasicRules(source.BasicRules))
        {
            target.BasicRules.Add(basic);
        }

        target.Agents.Clear();
        foreach (var agent in source.Agents)
        {
            target.Agents.Add(agent);
        }
    }

    private static AgentConfig CreateDefaultAgent(
        string workspaceId,
        string projectName,
        string workspacePath,
        string agentName,
        bool guardEnabled,
        IEnumerable<ToolPermission>? basicRules = null)
    {
        var agentId = $"agent-{Guid.NewGuid():N}"[..18];
        var shortName = agentName.EndsWith(" Agent", StringComparison.OrdinalIgnoreCase)
            ? agentName[..^6].Trim()
            : agentName;

        var normalizedBasic = ToolActionMapper.NormalizeBasicRules(basicRules);
        var permissions = new ObservableCollection<ToolPermission>();
        foreach (var basic in normalizedBasic)
        {
            permissions.Add(new ToolPermission
            {
                Tool = basic.Tool,
                Scope = basic.Scope,
                Decision = basic.Decision,
                IsCustomized = false
            });
        }

        return new AgentConfig
        {
            Id = agentId,
            Name = agentName,
            ShortName = string.IsNullOrWhiteSpace(shortName) ? agentName : shortName,
            ProjectId = workspaceId,
            ProjectName = projectName,
            WorkspacePath = workspacePath,
            GuardAttached = guardEnabled,
            Connected = false,
            Permissions = permissions,
            PathJailPatterns = [$"{workspacePath.TrimEnd('\\')}\\**"],
            ShellRegexPatterns = [@"(^|[;&|`(\s])(rm\s+-rf|del\s+/s|curl.*\|\s*sh|iwr.*\|\s*iex)"]
        };
    }

    private static ProjectWorkspace FromDto(WorkspaceDto dto)
    {
        var ws = new ProjectWorkspace
        {
            Id = dto.Id,
            Name = dto.Name,
            Path = dto.Path,
            FutureAccessToken = dto.FutureAccessToken,
            IsGuardAttached = dto.IsGuardAttached,
            BasicRules = new ObservableCollection<ToolPermission>(
                ToolActionMapper.NormalizeBasicRules(dto.BasicRules?.Select(b => new ToolPermission
                {
                    Tool = b.Tool,
                    Scope = b.Scope,
                    Decision = b.Decision,
                    IsCustomized = b.IsCustomized
                })))
        };

        foreach (var agentDto in dto.Agents)
        {
            ws.Agents.Add(FromDto(agentDto));
        }

        return ws;
    }

    private static AgentConfig FromDto(AgentConfigDto dto)
    {
        var agent = new AgentConfig
        {
            Id = dto.Id,
            Name = dto.Name,
            ShortName = dto.ShortName,
            ProjectId = dto.ProjectId,
            ProjectName = dto.ProjectName,
            WorkspacePath = dto.WorkspacePath,
            GuardAttached = dto.GuardAttached,
            Connected = dto.Connected
        };

        foreach (var perm in dto.Permissions)
        {
            agent.Permissions.Add(new ToolPermission
            {
                Tool = perm.Tool,
                Scope = perm.Scope,
                Decision = perm.Decision,
                IsCustomized = perm.IsCustomized
            });
        }

        foreach (var pattern in dto.PathJailPatterns)
        {
            agent.PathJailPatterns.Add(pattern);
        }

        foreach (var regex in dto.ShellRegexPatterns)
        {
            agent.ShellRegexPatterns.Add(regex);
        }

        return agent;
    }

    private static TelemetryCall FromDto(TelemetryCallDto dto) => new()
    {
        Id = dto.Id,
        Timestamp = dto.Timestamp,
        Decision = dto.Decision,
        IsFromAskPrompt = dto.IsFromAskPrompt,
        AgentName = dto.AgentName,
        ProjectName = dto.ProjectName,
        Tool = dto.Tool,
        Arguments = dto.Arguments,
        TriggeredRule = dto.TriggeredRule,
        ArgumentLabel = dto.ArgumentLabel,
        RelativeTimeLabel = dto.RelativeTimeLabel
    };

    private static PendingApprovalRequest FromDto(PendingApprovalDto dto) => new()
    {
        Id = dto.Id,
        ProjectName = dto.ProjectName,
        AgentName = dto.AgentName,
        Tool = dto.Tool,
        Arguments = dto.Arguments,
        TriggeredRule = dto.TriggeredRule
    };

    private void RaiseDashboardComputedProperties()
    {
        OnPropertyChanged(nameof(Kpis));
        OnPropertyChanged(nameof(GuardBannerText));
        OnPropertyChanged(nameof(HasWorkspaces));
        OnPropertyChanged(nameof(HasNoWorkspaces));
    }

    private void RaiseDpiProperties()
    {
        OnPropertyChanged(nameof(CurrentDpiMetrics));
        OnPropertyChanged(nameof(LogicalCanvasText));
        OnPropertyChanged(nameof(ScaleFactorText));
        OnPropertyChanged(nameof(LiveMonitorScaleText));
        OnPropertyChanged(nameof(SnappedHairlineText));
        OnPropertyChanged(nameof(ReadinessText));
        OnPropertyChanged(nameof(Is4KOptimal));
    }
}
