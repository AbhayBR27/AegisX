using AegisX.Models;

namespace AegisX.Daemon.Contracts;

public sealed record TelemetryCallRecord(
    string Id,
    DateTimeOffset TimestampUtc,
    TelemetryDecision Decision,
    bool IsFromAskPrompt,
    string WorkspaceId,
    string? AgentId,
    string AgentName,
    string ProjectName,
    string Tool,
    string Arguments,
    string TriggeredRule,
    string ArgumentLabel);

public sealed record SessionApprovalRecord(
    string AgentId,
    string Tool,
    DateTimeOffset GrantedUtc,
    DateTimeOffset? ExpiresUtc);

public sealed record ActiveProxyRecord(
    string Id,
    string AgentId,
    string WorkspaceId,
    int Pid,
    DateTimeOffset StartedUtc,
    DateTimeOffset LastHeartbeatUtc,
    int? ParentPid = null);

public interface ITelemetryRepository
{
    Task InsertAsync(TelemetryCallRecord record, CancellationToken ct = default);

    Task<int> InsertBatchAsync(IReadOnlyList<TelemetryCallRecord> records, CancellationToken ct = default);

    Task<IReadOnlyList<TelemetryCallRecord>> QueryAsync(
        TelemetryFilter filter,
        string? query,
        int limit,
        CancellationToken ct = default);

    Task<(int Allowed24h, int Blocked24h)> GetKpis24hAsync(
        DateTimeOffset utcNow,
        CancellationToken ct = default);

    Task<int> PruneOlderThanAsync(
        DateTimeOffset cutoffUtc,
        CancellationToken ct = default);
}

public interface ITelemetryAuditChannel
{
    int PendingCount { get; }

    bool TryEnqueue(TelemetryCallRecord record);

    ValueTask EnqueueAsync(TelemetryCallRecord record, CancellationToken ct = default);

    Task FlushAsync(CancellationToken ct = default);
}

public interface ISessionApprovalRepository
{
    Task GrantAsync(
        string agentId,
        string tool,
        DateTimeOffset grantedUtc,
        DateTimeOffset? expiresUtc,
        CancellationToken ct = default);

    Task<bool> IsApprovedAsync(
        string agentId,
        string tool,
        DateTimeOffset utcNow,
        CancellationToken ct = default);

    Task<IReadOnlySet<string>> GetApprovedToolsAsync(
        string agentId,
        DateTimeOffset utcNow,
        CancellationToken ct = default);

    Task<int> RevokeForAgentAsync(
        string agentId,
        CancellationToken ct = default);

    Task<int> PurgeExpiredAsync(
        DateTimeOffset utcNow,
        CancellationToken ct = default);
}

public interface IActiveProxyRepository
{
    Task UpsertAsync(ActiveProxyRecord record, CancellationToken ct = default);

    Task<bool> UpdateHeartbeatAsync(
        string proxyId,
        DateTimeOffset lastHeartbeatUtc,
        CancellationToken ct = default);

    Task<bool> DeleteAsync(string proxyId, CancellationToken ct = default);

    Task<int> DeleteAllAsync(CancellationToken ct = default);

    Task<IReadOnlyList<ActiveProxyRecord>> ListAsync(CancellationToken ct = default);

    Task<int> PruneStaleAsync(
        DateTimeOffset staleBeforeUtc,
        CancellationToken ct = default);
}

public interface IWorkspaceBoundaryRepository
{
    Task UpsertWorkspaceAsync(ProjectWorkspace workspace, CancellationToken ct = default);

    Task DeleteWorkspaceAsync(string workspaceId, CancellationToken ct = default);
}

public interface IWorkspaceGuardrailStore
{
    bool IsTamperedDenyAll { get; }

    string? IntegrityError { get; }

    void WarmUp();

    bool VerifyIntegrity(out string? error);

    IReadOnlyList<ProjectWorkspace> LoadAllWorkspaces();

    ProjectWorkspace? GetWorkspace(string workspaceId);

    (ProjectWorkspace Workspace, AgentConfig Agent)? FindAgent(string agentId);

    void SaveWorkspace(ProjectWorkspace workspace);

    void DeleteWorkspace(string workspaceId);
}
