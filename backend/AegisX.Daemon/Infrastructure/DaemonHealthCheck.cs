using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Infrastructure;

public sealed record DaemonHealthReport(
    bool IsHealthy,
    string ServiceVersion,
    string PipeEndpoint,
    bool DatabaseReady,
    bool VaultReady,
    bool TamperDenyAllActive,
    string? Error,
    DateTimeOffset CheckedAtUtc);

public interface IDaemonHealthCheck
{
    Task<DaemonHealthReport> CheckAsync(CancellationToken ct = default);
}

public sealed class DaemonHealthCheck : IDaemonHealthCheck
{
    private readonly SqliteConnectionFactory _connectionFactory;
    private readonly IWorkspaceGuardrailStore _vaultStore;
    private readonly AegisOptions _options;

    public DaemonHealthCheck(
        SqliteConnectionFactory connectionFactory,
        IWorkspaceGuardrailStore vaultStore,
        IOptions<AegisOptions> options)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        _vaultStore = vaultStore ?? throw new ArgumentNullException(nameof(vaultStore));
        _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
    }

    public async Task<DaemonHealthReport> CheckAsync(CancellationToken ct = default)
    {
        bool dbReady = false;
        bool vaultReady = false;
        string? error = null;

        try
        {
            await using var conn = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                SELECT COUNT(*)
                FROM sqlite_master
                WHERE type = 'table'
                  AND name IN ('telemetry_calls', 'session_approvals', 'active_proxies');
                """;
            var count = Convert.ToInt32(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
            dbReady = count == 3;
            if (!dbReady)
            {
                error = $"SQLite schema incomplete (expected 3 tables, found {count}).";
            }
        }
        catch (Exception ex)
        {
            error = $"Database check failed: {ex.Message}";
        }

        try
        {
            _vaultStore.WarmUp();
            vaultReady = _vaultStore.VerifyIntegrity(out var integrityErr) && !_vaultStore.IsTamperedDenyAll;
            if (!vaultReady)
            {
                var vaultErr = integrityErr ?? _vaultStore.IntegrityError ?? "Guardrail vault integrity check failed.";
                error = error is null ? vaultErr : $"{error}; {vaultErr}";
            }
        }
        catch (Exception ex)
        {
            vaultReady = false;
            error = error is null ? $"Vault check failed: {ex.Message}" : $"{error}; Vault check failed: {ex.Message}";
        }

        var resolvedEndpoint = PipeEndpointHelper.ResolveEndpoint(
            _options.NamedPipe.Endpoint,
            _options.NamedPipe.ScopeEndpointByUserSid);
        bool pipeValid = PipeEndpointHelper.TryExtractPipeName(resolvedEndpoint, out _, out var pipeErr);
        if (!pipeValid)
        {
            error = error is null ? pipeErr : $"{error}; {pipeErr}";
        }

        return new DaemonHealthReport(
            IsHealthy: dbReady && vaultReady && pipeValid,
            ServiceVersion: _options.ServiceVersion,
            PipeEndpoint: resolvedEndpoint,
            DatabaseReady: dbReady,
            VaultReady: vaultReady,
            TamperDenyAllActive: _vaultStore.IsTamperedDenyAll,
            Error: error,
            CheckedAtUtc: DateTimeOffset.UtcNow);
    }
}
