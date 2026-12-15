using AegisX.Helpers;
using System.Collections.ObjectModel;

namespace AegisX.Models;

public enum NavSection
{
    Dashboard,
    AgentMonitor,
    ProjectsRules,
    Settings
}

public enum PolicyRuleDecision
{
    Allow,
    Ask,
    Block
}

public enum TelemetryDecision
{
    Allowed,
    Approved,
    Blocked
}

public enum TelemetryFilter
{
    All,
    Allowed,
    Approved,
    Blocked
}

public enum RuleTab
{
    ToolPermissions,
    PathJail,
    ShellRegex
}

public sealed class ToolPermission : ObservableObject
{
    private string _scope = string.Empty;
    private PolicyRuleDecision _decision;
    private bool _isCustomized;

    public required string Tool { get; init; }

    public required string Scope
    {
        get => _scope;
        set => SetProperty(ref _scope, value);
    }

    public PolicyRuleDecision Decision
    {
        get => _decision;
        set
        {
            if (SetProperty(ref _decision, value))
            {
                OnPropertyChanged(nameof(IsAllow));
                OnPropertyChanged(nameof(IsAsk));
                OnPropertyChanged(nameof(IsBlock));
            }
        }
    }

    public bool IsCustomized
    {
        get => _isCustomized;
        set => SetProperty(ref _isCustomized, value);
    }

    public bool IsAllow => Decision == PolicyRuleDecision.Allow;
    public bool IsAsk => Decision == PolicyRuleDecision.Ask;
    public bool IsBlock => Decision == PolicyRuleDecision.Block;
}

public sealed class AgentConfig : ObservableObject
{
    private bool _guardAttached;
    private bool _connected;
    private bool _overrideBasicRules;

    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string ShortName { get; init; }
    public required string ProjectId { get; init; }
    public required string ProjectName { get; init; }
    public required string WorkspacePath { get; init; }

    public bool GuardAttached
    {
        get => _guardAttached;
        set => SetProperty(ref _guardAttached, value);
    }

    public bool Connected
    {
        get => _connected;
        set => SetProperty(ref _connected, value);
    }

    public bool OverrideBasicRules
    {
        get => _overrideBasicRules;
        set => SetProperty(ref _overrideBasicRules, value);
    }

    public ObservableCollection<ToolPermission> Permissions { get; init; } = [];
    public ObservableCollection<string> PathJailPatterns { get; init; } = [];
    public ObservableCollection<string> ShellRegexPatterns { get; init; } = [];

    public string DisplayHeader => $"{Name} ({ProjectName})";
    public string WorkspaceSubtitle => $"Workspace: {WorkspacePath}";
    public override string ToString() => Name;
}

public sealed record WorkspaceAncestorRef(string Id, string Name, string Path);

public static class WorkspacePathHierarchy
{
    public static string NormalizeComparablePath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        var normalized = rawPath.Trim().Replace('/', '\\');
        if (normalized.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            normalized = @"\\" + normalized[8..];
        }
        else if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        try
        {
            normalized = Path.GetFullPath(normalized);
        }
        catch
        {
            // Keep sanitized relative/raw string if GetFullPath rejects synthetic test strings
        }

        return normalized.Length > 3 ? normalized.TrimEnd(Path.DirectorySeparatorChar) : normalized;
    }

    public static bool IsStrictAncestorPath(string? ancestorPath, string? candidatePath)
    {
        var ancestor = NormalizeComparablePath(ancestorPath);
        var candidate = NormalizeComparablePath(candidatePath);
        if (string.IsNullOrEmpty(ancestor) || string.IsNullOrEmpty(candidate))
        {
            return false;
        }

        if (string.Equals(ancestor, candidate, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Drive root (e.g. "C:\") already ends with '\'
        var prefix = ancestor[^1] == Path.DirectorySeparatorChar
            ? ancestor
            : $"{ancestor}{Path.DirectorySeparatorChar}";
        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsEqualOrDescendantPath(string? workspacePath, string? candidatePath)
    {
        var root = NormalizeComparablePath(workspacePath);
        var candidate = NormalizeComparablePath(candidatePath);
        if (string.IsNullOrEmpty(root) || string.IsNullOrEmpty(candidate))
        {
            return false;
        }

        if (string.Equals(root, candidate, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var prefix = root.EndsWith('\\') ? root : $"{root}\\";
        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    public static ProjectWorkspace? ResolveMostSpecificWorkspace(
        IEnumerable<ProjectWorkspace> workspaces,
        string? candidatePath)
    {
        var candidate = NormalizeComparablePath(candidatePath);
        if (string.IsNullOrEmpty(candidate))
        {
            return null;
        }

        ProjectWorkspace? bestMatch = null;
        int bestLength = -1;

        foreach (var ws in workspaces)
        {
            var root = NormalizeComparablePath(ws.Path);
            if (string.IsNullOrEmpty(root))
            {
                continue;
            }

            bool matches = string.Equals(candidate, root, StringComparison.OrdinalIgnoreCase) ||
                           candidate.StartsWith(root.EndsWith('\\') ? root : $"{root}\\", StringComparison.OrdinalIgnoreCase);
            if (matches && root.Length > bestLength)
            {
                bestLength = root.Length;
                bestMatch = ws;
            }
        }

        return bestMatch;
    }

    public static IReadOnlyList<ProjectWorkspace> GetStrictAncestors(
        IEnumerable<ProjectWorkspace> workspaces,
        string? candidatePath)
    {
        return workspaces
            .Where(w => IsStrictAncestorPath(w.Path, candidatePath))
            .OrderBy(w => NormalizeComparablePath(w.Path).Length)
            .ThenBy(w => w.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<ProjectWorkspace> GetStrictDescendants(
        IEnumerable<ProjectWorkspace> workspaces,
        string? ancestorPath)
    {
        return workspaces
            .Where(w => IsStrictAncestorPath(ancestorPath, w.Path))
            .OrderBy(w => NormalizeComparablePath(w.Path).Length)
            .ThenBy(w => w.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static void ApplyHierarchyMetadata(IReadOnlyCollection<ProjectWorkspace> workspaces)
    {
        var list = workspaces.Where(w => w is not null).ToList();
        var normalizedPaths = list.ToDictionary(w => w, w => NormalizeComparablePath(w.Path));

        foreach (var ws in list)
        {
            var normTarget = normalizedPaths[ws];
            var ancestors = list
                .Where(other => !ReferenceEquals(other, ws) &&
                                !string.Equals(other.Id, ws.Id, StringComparison.OrdinalIgnoreCase) &&
                                IsStrictAncestorPath(normalizedPaths[other], normTarget))
                .OrderBy(other => normalizedPaths[other].Length)
                .ThenBy(other => other.Path, StringComparer.OrdinalIgnoreCase)
                .ToList();

            bool hasChild = list.Any(other =>
                !ReferenceEquals(other, ws) &&
                !string.Equals(other.Id, ws.Id, StringComparison.OrdinalIgnoreCase) &&
                IsStrictAncestorPath(normTarget, normalizedPaths[other]));

            var guardingAncestors = ancestors
                .Where(a => a.IsGuardAttached)
                .Select(a => new WorkspaceAncestorRef(a.Id, a.Name, a.Path))
                .ToList();

            var nearestGuardingParent = guardingAncestors.Count > 0 ? guardingAncestors[^1] : null;
            ws.SetHierarchyState(
                guardingAncestors: guardingAncestors,
                guardingParentId: nearestGuardingParent?.Id,
                guardingParentName: nearestGuardingParent?.Name,
                hasRegisteredParent: ancestors.Count > 0,
                hasRegisteredChildren: hasChild);
        }
    }
}

public sealed class ProjectWorkspace : ObservableObject
{
    private bool _isGuardAttached = true;
    private string? _guardingParentId;
    private string? _guardingParentName;
    private IReadOnlyList<WorkspaceAncestorRef> _guardingAncestors = [];
    private bool _hasRegisteredParent;
    private bool _hasRegisteredChildren;

    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Path { get; init; }
    public string? FutureAccessToken { get; set; }

    public bool IsGuardAttached
    {
        get => _isGuardAttached;
        set
        {
            if (SetProperty(ref _isGuardAttached, value))
            {
                OnPropertyChanged(nameof(IsGuardDetached));
                OnPropertyChanged(nameof(GuardEnabled));
                OnPropertyChanged(nameof(EffectiveGuardAttached));
                OnPropertyChanged(nameof(EffectiveGuardDetached));
                OnPropertyChanged(nameof(GuardStateLabel));
            }
        }
    }

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsGuardDetached => !IsGuardAttached;

    public bool GuardEnabled
    {
        get => IsGuardAttached;
        set => IsGuardAttached = value;
    }

    [System.Text.Json.Serialization.JsonIgnore]
    public bool EffectiveGuardAttached => IsGuardAttached || _guardingAncestors.Count > 0;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool EffectiveGuardDetached => !EffectiveGuardAttached;

    [System.Text.Json.Serialization.JsonIgnore]
    public string? GuardingParentId => _guardingParentId;

    [System.Text.Json.Serialization.JsonIgnore]
    public string? GuardingParentName => _guardingParentName;

    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<WorkspaceAncestorRef> GuardingAncestors => _guardingAncestors;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasRegisteredParent => _hasRegisteredParent;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasRegisteredChildren => _hasRegisteredChildren;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsGuardedViaParent => !string.IsNullOrWhiteSpace(_guardingParentId);

    [System.Text.Json.Serialization.JsonIgnore]
    public string GuardingParentBadgeText => !string.IsNullOrWhiteSpace(_guardingParentName)
        ? $"Guard ON via {_guardingParentName}"
        : string.Empty;

    public void SetHierarchyState(
        IReadOnlyList<WorkspaceAncestorRef> guardingAncestors,
        string? guardingParentId,
        string? guardingParentName,
        bool hasRegisteredParent,
        bool hasRegisteredChildren)
    {
        bool prevEffective = EffectiveGuardAttached;
        bool parentChanged = !string.Equals(_guardingParentId, guardingParentId, StringComparison.OrdinalIgnoreCase) ||
                             !string.Equals(_guardingParentName, guardingParentName, StringComparison.Ordinal);

        _guardingAncestors = guardingAncestors ?? [];
        _guardingParentId = guardingParentId;
        _guardingParentName = guardingParentName;
        _hasRegisteredParent = hasRegisteredParent;
        _hasRegisteredChildren = hasRegisteredChildren;

        if (prevEffective != EffectiveGuardAttached || parentChanged)
        {
            OnPropertyChanged(nameof(EffectiveGuardAttached));
            OnPropertyChanged(nameof(EffectiveGuardDetached));
            OnPropertyChanged(nameof(GuardStateLabel));
        }

        if (parentChanged)
        {
            OnPropertyChanged(nameof(GuardingParentId));
            OnPropertyChanged(nameof(GuardingParentName));
            OnPropertyChanged(nameof(IsGuardedViaParent));
            OnPropertyChanged(nameof(GuardingParentBadgeText));
        }

        OnPropertyChanged(nameof(GuardingAncestors));
        OnPropertyChanged(nameof(HasRegisteredParent));
        OnPropertyChanged(nameof(HasRegisteredChildren));
    }

    public string GuardStateLabel => IsGuardAttached ? "ON" : "OFF";
    public string WorkspaceSubtitle => $"Workspace: {Path}";
    public ObservableCollection<ToolPermission> BasicRules { get; init; } = [];
    public ObservableCollection<AgentConfig> Agents { get; init; } = [];

    public string AgentsSummary =>
        Agents.Count == 0
            ? "No per-agent overrides configured"
            : $"Agents: {string.Join(" · ", Agents.Select(a => a.ShortName))}";

    public override string ToString() => Name;
}

public sealed class ActiveProxy : ObservableObject
{
    private int _uptimeSeconds;

    public required string Id { get; init; }
    public required string AgentId { get; init; }
    public required string AgentName { get; init; }
    public required string ProjectName { get; init; }
    public required int Pid { get; init; }

    public int UptimeSeconds
    {
        get => _uptimeSeconds;
        set
        {
            if (SetProperty(ref _uptimeSeconds, value))
            {
                OnPropertyChanged(nameof(PidAndUptimeText));
            }
        }
    }

    public string ProjectSummary => $"Project: {ProjectName}";
    public string PidAndUptimeText =>
        $"PID {Pid}  |  Uptime {Services.PolicyEngine.FormatUptime(UptimeSeconds)}";
}

/// <summary>
/// Live observable representation of a running OS AI agent for flicker-free in-place UI updates.
/// </summary>
public sealed class AgentItemViewModel : ObservableObject
{
    private string _name = string.Empty;
    private string _sourceType = "CLI";
    private string _agentArchetype = "Agentic CLI";
    private string _providerOrPort = string.Empty;
    private string _workingDirectory = string.Empty;
    private bool _isGuarded;
    private string _protectionLabel = "Unguarded";
    private int _activeToolCount;
    private int _attachedMcpCount;
    private string _attachedMcpServersText = string.Empty;
    private string? _guardedProxyId;
    private string? _matchedWorkspaceId;
    private string? _matchedWorkspaceName;
    private string? _matchedAgentId;
    private string? _commandLine;
    private string? _terminalHost;
    private string? _shellProcess;
    private string? _attributionSource;
    private string? _hostAppName;
    private string? _innerTaskAgent;
    private string? _activeTaskName;
    private string? _projectName;
    private string? _projectPath;
    private int? _shellPid;

    public required string Id { get; init; }
    public required int Pid { get; init; }
    public required string ProcessName { get; init; }

    public string Name
    {
        get => _name;
        set
        {
            if (SetProperty(ref _name, value))
            {
                OnPropertyChanged(nameof(ProcessAndPidText));
                OnPropertyChanged(nameof(PrimaryDisplayName));
            }
        }
    }

    public string SourceType
    {
        get => _sourceType;
        set => SetProperty(ref _sourceType, value);
    }

    public string AgentArchetype
    {
        get => _agentArchetype;
        set => SetProperty(ref _agentArchetype, string.IsNullOrWhiteSpace(value) ? "Agentic CLI" : value);
    }

    public string ProviderOrPort
    {
        get => _providerOrPort;
        set
        {
            if (SetProperty(ref _providerOrPort, value))
            {
                OnPropertyChanged(nameof(HasProviderOrPort));
            }
        }
    }

    public string WorkingDirectory
    {
        get => _workingDirectory;
        set
        {
            if (SetProperty(ref _workingDirectory, value))
            {
                OnPropertyChanged(nameof(DirectoryOrWorkspaceSummary));
                OnPropertyChanged(nameof(ProjectFolderName));
                OnPropertyChanged(nameof(ProjectName));
                OnPropertyChanged(nameof(HasProjectFolder));
                OnPropertyChanged(nameof(WorkingDirectoryDisplay));
                OnPropertyChanged(nameof(ProjectPath));
            }
        }
    }

    public bool IsGuarded
    {
        get => _isGuarded;
        set
        {
            if (SetProperty(ref _isGuarded, value))
            {
                ProtectionLabel = value ? "Guarded" : "Unguarded";
            }
        }
    }

    public string ProtectionLabel
    {
        get => _protectionLabel;
        set => SetProperty(ref _protectionLabel, value);
    }

    public int ActiveToolCount
    {
        get => _activeToolCount;
        set
        {
            if (SetProperty(ref _activeToolCount, value))
            {
                OnPropertyChanged(nameof(ActiveToolCountText));
            }
        }
    }

    public int AttachedMcpCount
    {
        get => _attachedMcpCount;
        set
        {
            if (SetProperty(ref _attachedMcpCount, value))
            {
                OnPropertyChanged(nameof(HasAttachedMcp));
                OnPropertyChanged(nameof(AttachedMcpBadgeText));
            }
        }
    }

    public string AttachedMcpServersText
    {
        get => _attachedMcpServersText;
        set
        {
            if (SetProperty(ref _attachedMcpServersText, value))
            {
                OnPropertyChanged(nameof(AttachedMcpBadgeText));
            }
        }
    }

    public string? GuardedProxyId
    {
        get => _guardedProxyId;
        set => SetProperty(ref _guardedProxyId, value);
    }

    public string? MatchedWorkspaceId
    {
        get => _matchedWorkspaceId;
        set => SetProperty(ref _matchedWorkspaceId, value);
    }

    public string? MatchedWorkspaceName
    {
        get => _matchedWorkspaceName;
        set
        {
            if (SetProperty(ref _matchedWorkspaceName, value))
            {
                OnPropertyChanged(nameof(DirectoryOrWorkspaceSummary));
                OnPropertyChanged(nameof(ProjectFolderName));
                OnPropertyChanged(nameof(ProjectName));
                OnPropertyChanged(nameof(HasProjectFolder));
            }
        }
    }

    public string? MatchedAgentId
    {
        get => _matchedAgentId;
        set => SetProperty(ref _matchedAgentId, value);
    }

    public string? CommandLine
    {
        get => _commandLine;
        set => SetProperty(ref _commandLine, value);
    }

    public string? TerminalHost
    {
        get => _terminalHost;
        set
        {
            if (SetProperty(ref _terminalHost, value))
            {
                OnPropertyChanged(nameof(HasLineage));
                OnPropertyChanged(nameof(LineageText));
            }
        }
    }

    public string? ShellProcess
    {
        get => _shellProcess;
        set
        {
            if (SetProperty(ref _shellProcess, value))
            {
                OnPropertyChanged(nameof(HasLineage));
                OnPropertyChanged(nameof(LineageText));
            }
        }
    }

    public string? AttributionSource
    {
        get => _attributionSource;
        set
        {
            if (SetProperty(ref _attributionSource, value))
            {
                OnPropertyChanged(nameof(HasAttributionSource));
            }
        }
    }

    public string? HostAppName
    {
        get => _hostAppName;
        set
        {
            if (SetProperty(ref _hostAppName, value))
            {
                OnPropertyChanged(nameof(HasHostApp));
                OnPropertyChanged(nameof(HostAppDisplayText));
            }
        }
    }

    public string? InnerTaskAgent
    {
        get => _innerTaskAgent;
        set
        {
            if (SetProperty(ref _innerTaskAgent, value))
            {
                OnPropertyChanged(nameof(HasInnerTaskAgent));
                OnPropertyChanged(nameof(PrimaryDisplayName));
            }
        }
    }

    public string? ActiveTaskName
    {
        get => _activeTaskName;
        set
        {
            if (SetProperty(ref _activeTaskName, value))
            {
                OnPropertyChanged(nameof(HasActiveTaskName));
            }
        }
    }

    public bool HasHostApp => !string.IsNullOrWhiteSpace(HostAppName);
    public bool HasInnerTaskAgent => !string.IsNullOrWhiteSpace(InnerTaskAgent);
    public bool HasActiveTaskName => !string.IsNullOrWhiteSpace(ActiveTaskName);
    public string PrimaryDisplayName => !string.IsNullOrWhiteSpace(InnerTaskAgent) ? InnerTaskAgent! : Name;
    public string HostAppDisplayText => !string.IsNullOrWhiteSpace(HostAppName) ? $"in {HostAppName}" : string.Empty;

    public bool HasLineage => !string.IsNullOrWhiteSpace(TerminalHost) || !string.IsNullOrWhiteSpace(ShellProcess);
    public bool HasAttributionSource => !string.IsNullOrWhiteSpace(AttributionSource);
    public string LineageText
    {
        get
        {
            var host = TerminalHost?.Trim();
            var shell = string.IsNullOrWhiteSpace(ShellProcess)
                ? null
                : (ShellProcess.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? ShellProcess.Trim()
                    : $"{ShellProcess.Trim()}.exe");

            if (!string.IsNullOrWhiteSpace(host) && !string.IsNullOrWhiteSpace(shell))
            {
                return $"via {host} · {shell}";
            }

            if (!string.IsNullOrWhiteSpace(host))
            {
                return $"via {host}";
            }

            return !string.IsNullOrWhiteSpace(shell) ? $"via {shell}" : string.Empty;
        }
    }

    public bool HasProviderOrPort => !string.IsNullOrWhiteSpace(ProviderOrPort);
    public bool HasAttachedMcp => AttachedMcpCount > 0;
    public string AttachedMcpBadgeText => !string.IsNullOrWhiteSpace(AttachedMcpServersText)
        ? $"{AttachedMcpCount} MCP ({AttachedMcpServersText})"
        : AttachedMcpCount == 1 ? "1 MCP" : $"{AttachedMcpCount} MCP";
    public string ProjectFolderName
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(MatchedWorkspaceName))
            {
                return MatchedWorkspaceName!;
            }

            if (!string.IsNullOrWhiteSpace(WorkingDirectory))
            {
                var leaf = System.IO.Path.GetFileName(WorkingDirectory.TrimEnd('\\', '/'));
                return string.IsNullOrWhiteSpace(leaf) ? WorkingDirectory : leaf;
            }

            return "No workspace";
        }
    }
    public string ProjectName
    {
        get => !string.IsNullOrWhiteSpace(_projectName) ? _projectName! : ProjectFolderName;
        set
        {
            if (SetProperty(ref _projectName, string.IsNullOrWhiteSpace(value) ? null : value))
            {
                OnPropertyChanged(nameof(HasProjectFolder));
            }
        }
    }

    public bool HasProjectFolder =>
        !string.IsNullOrWhiteSpace(_projectPath) ||
        !string.IsNullOrWhiteSpace(_projectName) ||
        !string.IsNullOrWhiteSpace(WorkingDirectory) ||
        !string.IsNullOrWhiteSpace(MatchedWorkspaceName);

    public string ProjectPath
    {
        get => !string.IsNullOrWhiteSpace(_projectPath) ? _projectPath! : WorkingDirectoryDisplay;
        set
        {
            if (SetProperty(ref _projectPath, string.IsNullOrWhiteSpace(value) ? null : value))
            {
                OnPropertyChanged(nameof(HasProjectFolder));
            }
        }
    }

    public int? ShellPid
    {
        get => _shellPid;
        set => SetProperty(ref _shellPid, value);
    }
    public string WorkingDirectoryDisplay => string.IsNullOrWhiteSpace(WorkingDirectory)
        ? "No workspace folder assigned (click Guard Project to bind)"
        : WorkingDirectory;
    public string PidText => $"PID {Pid}";
    public string ProcessAndPidText => $"{ProcessName} • PID {Pid}";
    public string ActiveToolCountText => ActiveToolCount == 1 ? "1 tool" : $"{ActiveToolCount} tools";
    public string DirectoryOrWorkspaceSummary =>
        !string.IsNullOrWhiteSpace(MatchedWorkspaceName) && !string.IsNullOrWhiteSpace(WorkingDirectory)
            ? $"{MatchedWorkspaceName} • {WorkingDirectory}"
            : !string.IsNullOrWhiteSpace(MatchedWorkspaceName)
                ? $"Project: {MatchedWorkspaceName}"
                : !string.IsNullOrWhiteSpace(WorkingDirectory)
                    ? WorkingDirectory
                    : "System-wide (no workspace path)";
}

public sealed class TelemetryCall
{
    public required string Id { get; init; }
    public required string Timestamp { get; init; }
    public required TelemetryDecision Decision { get; init; }
    public bool IsFromAskPrompt { get; init; }
    public required string AgentName { get; init; }
    public required string ProjectName { get; init; }
    public required string Tool { get; init; }
    public required string Arguments { get; init; }
    public required string TriggeredRule { get; init; }
    public required string ArgumentLabel { get; init; }
    public required string RelativeTimeLabel { get; init; }

    public string CompactSummary => $"{Tool} {Arguments}";
    public string AgentAndTimeSummary => $"{AgentName} • {RelativeTimeLabel}";

    public string BadgeKey => IsFromAskPrompt && Decision == TelemetryDecision.Approved
        ? "ASK_APPROVED"
        : Decision switch
        {
            TelemetryDecision.Allowed => "ALLOWED",
            TelemetryDecision.Approved => "APPROVED",
            _ => "BLOCKED"
        };
}

public sealed class PendingApprovalRequest
{
    public string Id { get; init; } = string.Empty;
    public string ProjectName { get; init; } = string.Empty;
    public string AgentName { get; init; } = string.Empty;
    public string Tool { get; init; } = string.Empty;
    public string Arguments { get; init; } = string.Empty;
    public string TriggeredRule { get; init; } = string.Empty;
}

public sealed record DisplayProfile(
    string Id,
    string Label,
    int PhysicalWidth,
    int PhysicalHeight,
    int RecommendedDpi)
{
    public string DropdownDisplay => $"{Label} — Recommended {RecommendedDpi}%";
}
