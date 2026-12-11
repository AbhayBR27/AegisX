using AegisX.Daemon.Contracts;
using AegisX.Models;

namespace AegisX.Daemon.Services;

public sealed class TelemetryQueryService : ITelemetryQueryService
{
    private readonly ITelemetryRepository _telemetryRepository;
    private readonly IWorkspaceGuardrailStore _guardrailStore;
    private readonly IActiveProxyRepository _proxyRepository;

    public TelemetryQueryService(
        ITelemetryRepository telemetryRepository,
        IWorkspaceGuardrailStore guardrailStore,
        IActiveProxyRepository proxyRepository)
    {
        _telemetryRepository = telemetryRepository ?? throw new ArgumentNullException(nameof(telemetryRepository));
        _guardrailStore = guardrailStore ?? throw new ArgumentNullException(nameof(guardrailStore));
        _proxyRepository = proxyRepository ?? throw new ArgumentNullException(nameof(proxyRepository));
    }

    public async Task<TelemetryListResponse> QueryAsync(
        TelemetryQueryRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var now = DateTimeOffset.UtcNow;
        var limit = Math.Clamp(request.Limit <= 0 ? 200 : request.Limit, 1, 5000);
        var records = await _telemetryRepository.QueryAsync(request.Filter, request.Query, limit, ct).ConfigureAwait(false);
        var (allowed24h, blocked24h) = await _telemetryRepository.GetKpis24hAsync(now, ct).ConfigureAwait(false);

        var workspaces = _guardrailStore.LoadAllWorkspaces();
        var proxies = await _proxyRepository.ListAsync(ct).ConfigureAwait(false);

        var dtos = records.Select(r => TelemetryMapper.ToDto(r, now)).ToList();
        var kpis = new DashboardKpisDto(
            GuardedFolders: workspaces.Count,
            ActiveGuardedProjects: workspaces.Count(w => w.GuardEnabled),
            ActiveAgents: proxies.Count,
            Allowed24h: allowed24h,
            Blocked24h: blocked24h);

        return new TelemetryListResponse(dtos, kpis);
    }
}
