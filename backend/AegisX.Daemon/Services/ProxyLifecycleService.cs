using System.ComponentModel;
using System.Diagnostics;
using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

public sealed class ProxyLifecycleService : IProxyLifecycleService
{
    private readonly IActiveProxyRepository _proxyRepository;
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly ILogger<ProxyLifecycleService> _logger;
    private readonly IAgentDiscoveryService? _discoveryService;

    public ProxyLifecycleService(
        IActiveProxyRepository proxyRepository,
        IWorkspaceGuardrailStore guardrailStore,
        IIpcEventBroadcaster broadcaster,
        ILogger<ProxyLifecycleService> logger,
        IAgentDiscoveryService? discoveryService = null)
    {
        _proxyRepository = proxyRepository ?? throw new ArgumentNullException(nameof(proxyRepository));
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _broadcaster = broadcaster ?? throw new ArgumentNullException(nameof(broadcaster));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _discoveryService = discoveryService;
    }

    public async Task<ProxyRegisterResponse> RegisterProxyAsync(
        ProxyRegisterRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var found = _guardrailStore.FindAgent(request.AgentId);
        if (found is null)
        {
            return new ProxyRegisterResponse(
                Ok: false,
                ProxyId: null,
                AgentId: request.AgentId,
                Error: $"Unregistered agent profile '{request.AgentId}'.");
        }

        var (workspace, agent) = found.Value;
        var now = DateTimeOffset.UtcNow;
        var proxyId = $"proxy-{Guid.NewGuid():N}"[..18];

        var record = new ActiveProxyRecord(
            Id: proxyId,
            AgentId: agent.Id,
            WorkspaceId: workspace.Id,
            Pid: request.Pid,
            StartedUtc: now,
            LastHeartbeatUtc: now,
            ParentPid: request.ParentPid);

        await _proxyRepository.UpsertAsync(record, ct).ConfigureAwait(false);
        await BroadcastProxyListAsync(ct).ConfigureAwait(false);

        _logger.LogInformation(
            "Registered proxy {ProxyId} for agent {AgentId} (PID {Pid}) in workspace {WorkspaceId}.",
            proxyId,
            agent.Id,
            request.Pid,
            workspace.Id);

        return new ProxyRegisterResponse(
            Ok: true,
            ProxyId: proxyId,
            AgentId: agent.Id,
            WorkspaceId: workspace.Id,
            ProjectName: workspace.Name,
            AgentName: agent.Name);
    }

    public async Task<IpcAckResponse> HeartbeatAsync(
        ProxyHeartbeatRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        bool updated = await _proxyRepository
            .UpdateHeartbeatAsync(request.ProxyId, DateTimeOffset.UtcNow, ct)
            .ConfigureAwait(false);

        return updated
            ? new IpcAckResponse(true)
            : new IpcAckResponse(false, $"Proxy '{request.ProxyId}' is not registered.");
    }

    public async Task<IpcAckResponse> UnregisterProxyAsync(
        ProxyUnregisterRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        bool deleted = await _proxyRepository.DeleteAsync(request.ProxyId, ct).ConfigureAwait(false);
        if (deleted)
        {
            await BroadcastProxyListAsync(ct).ConfigureAwait(false);
            _logger.LogInformation("Unregistered proxy {ProxyId} (PID {Pid}).", request.ProxyId, request.Pid);
        }

        return new IpcAckResponse(true, deleted ? "Proxy unregistered." : "Proxy was already unregistered.");
    }

    public async Task<IpcAckResponse> KillProxyAsync(
        ProxyKillRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.ProxyId))
        {
            return new IpcAckResponse(false, "ProxyId is required.");
        }

        var existing = (await _proxyRepository.ListAsync(ct).ConfigureAwait(false))
            .FirstOrDefault(p => string.Equals(p.Id, request.ProxyId, StringComparison.OrdinalIgnoreCase));

        if (existing is null)
        {
            return new IpcAckResponse(false, $"Proxy '{request.ProxyId}' not found.");
        }

        TryKillProcessTree(existing.Pid, existing.Id);

        bool deleted = await _proxyRepository.DeleteAsync(existing.Id, ct).ConfigureAwait(false);
        await BroadcastProxyListAsync(ct).ConfigureAwait(false);

        return new IpcAckResponse(deleted, $"Proxy '{existing.Id}' terminated.");
    }

    public async Task<IpcAckResponse> RestartAllProxiesAsync(CancellationToken ct = default)
    {
        var proxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
        int pruned = 0;

        foreach (var proxy in proxies)
        {
            if (!IsProcessAlive(proxy.Pid))
            {
                if (await _proxyRepository.DeleteAsync(proxy.Id, ct).ConfigureAwait(false))
                {
                    pruned++;
                }
            }
        }

        await BroadcastProxyListAsync(ct).ConfigureAwait(false);
        _logger.LogInformation("RestartAllProxies cleared {PrunedCount} stale/terminated proxy entries.", pruned);

        return new IpcAckResponse(true, $"Cleared {pruned} stale proxy entries.");
    }

    public async Task<IReadOnlyList<ActiveProxyDto>> ListActiveProxiesAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var records = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);
        var workspaces = _guardrailStore.LoadAllWorkspaces();

        var agentLookup = new Dictionary<string, (string AgentName, string ProjectName)>(StringComparer.OrdinalIgnoreCase);
        var workspaceLookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ws in workspaces)
        {
            workspaceLookup[ws.Id] = ws.Name;
            foreach (var agent in ws.Agents)
            {
                agentLookup[agent.Id] = (agent.Name, ws.Name);
            }
        }

        return records.Select(r =>
        {
            string agentName = agentLookup.TryGetValue(r.AgentId, out var info)
                ? info.AgentName
                : r.AgentId;
            string projectName = agentLookup.TryGetValue(r.AgentId, out info)
                ? info.ProjectName
                : workspaceLookup.TryGetValue(r.WorkspaceId, out var wsName)
                    ? wsName
                    : r.WorkspaceId;

            int uptime = Math.Max(0, (int)(now - r.StartedUtc).TotalSeconds);

            return new ActiveProxyDto(
                Id: r.Id,
                AgentId: r.AgentId,
                WorkspaceId: r.WorkspaceId,
                AgentName: agentName,
                ProjectName: projectName,
                Pid: r.Pid,
                StartedUtc: r.StartedUtc,
                LastHeartbeatUtc: r.LastHeartbeatUtc,
                UptimeSeconds: uptime);
        }).ToList();
    }

    private async Task BroadcastProxyListAsync(CancellationToken ct)
    {
        try
        {
            var active = await ListActiveProxiesAsync(ct).ConfigureAwait(false);
            await _broadcaster.BroadcastAsync(IpcMessageTypes.ProxyUpdated, new ProxyListEvent(active), ct).ConfigureAwait(false);
            if (_discoveryService is not null)
            {
                await _discoveryService.RefreshGuardedStateAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to broadcast proxy.updated event.");
        }
    }

    private void TryKillProcessTree(int pid, string proxyId)
    {
        if (pid <= 0 || pid == Environment.ProcessId)
        {
            return;
        }

        try
        {
            using var process = Process.GetProcessById(pid);
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                _logger.LogInformation("Killed process tree for proxy {ProxyId} (PID {Pid}).", proxyId, pid);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            _logger.LogDebug(ex, "Process PID {Pid} for proxy {ProxyId} is no longer running.", pid, proxyId);
        }
    }

    private static bool IsProcessAlive(int pid)
    {
        if (pid <= 0)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }
}
