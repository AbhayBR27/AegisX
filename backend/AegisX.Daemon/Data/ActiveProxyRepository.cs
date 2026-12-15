using System.Globalization;
using AegisX.Daemon.Contracts;

namespace AegisX.Daemon.Data;

public sealed class ActiveProxyRepository : IActiveProxyRepository, IDisposable
{
    private readonly SqliteConnectionFactory _connectionFactory;
    private readonly SemaphoreSlim _cacheGate = new(1, 1);
    private IReadOnlyList<ActiveProxyRecord>? _cachedList;

    public ActiveProxyRepository(SqliteConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
    }

    public async Task UpsertAsync(ActiveProxyRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        await _cacheGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO active_proxies (id, agent_id, workspace_id, pid, started_utc, last_heartbeat_utc)
                VALUES (@id, @agent_id, @workspace_id, @pid, @started_utc, @last_heartbeat_utc)
                ON CONFLICT(id) DO UPDATE SET
                    agent_id = excluded.agent_id,
                    workspace_id = excluded.workspace_id,
                    pid = excluded.pid,
                    started_utc = excluded.started_utc,
                    last_heartbeat_utc = excluded.last_heartbeat_utc;
                """;

            cmd.Parameters.AddWithValue("@id", record.Id);
            cmd.Parameters.AddWithValue("@agent_id", record.AgentId);
            cmd.Parameters.AddWithValue("@workspace_id", record.WorkspaceId);
            cmd.Parameters.AddWithValue("@pid", record.Pid);
            cmd.Parameters.AddWithValue("@started_utc", record.StartedUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("@last_heartbeat_utc", record.LastHeartbeatUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

            if (Volatile.Read(ref _cachedList) is { } current)
            {
                var next = current
                    .Where(p => !string.Equals(p.Id, record.Id, StringComparison.Ordinal))
                    .Append(record)
                    .OrderByDescending(p => p.StartedUtc)
                    .ToArray();
                Volatile.Write(ref _cachedList, next);
            }
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    public async Task<bool> UpdateHeartbeatAsync(
        string proxyId,
        DateTimeOffset lastHeartbeatUtc,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(proxyId))
        {
            return false;
        }

        await _cacheGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                UPDATE active_proxies
                SET last_heartbeat_utc = @last_heartbeat_utc
                WHERE id = @id;
                """;
            cmd.Parameters.AddWithValue("@id", proxyId);
            cmd.Parameters.AddWithValue("@last_heartbeat_utc", lastHeartbeatUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

            bool updated = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
            if (updated && Volatile.Read(ref _cachedList) is { } current)
            {
                var next = current
                    .Select(p => string.Equals(p.Id, proxyId, StringComparison.Ordinal)
                        ? p with { LastHeartbeatUtc = lastHeartbeatUtc.ToUniversalTime() }
                        : p)
                    .ToArray();
                Volatile.Write(ref _cachedList, next);
            }

            return updated;
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    public async Task<bool> DeleteAsync(string proxyId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(proxyId))
        {
            return false;
        }

        await _cacheGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "DELETE FROM active_proxies WHERE id = @id;";
            cmd.Parameters.AddWithValue("@id", proxyId);

            bool deleted = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
            if (deleted && Volatile.Read(ref _cachedList) is { } current)
            {
                var next = current
                    .Where(p => !string.Equals(p.Id, proxyId, StringComparison.Ordinal))
                    .ToArray();
                Volatile.Write(ref _cachedList, next);
            }

            return deleted;
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    public async Task<int> DeleteAllAsync(CancellationToken ct = default)
    {
        await _cacheGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "DELETE FROM active_proxies;";
            int deleted = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            Volatile.Write(ref _cachedList, Array.Empty<ActiveProxyRecord>());
            return deleted;
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    public Task<IReadOnlyList<ActiveProxyRecord>> ListAsync(CancellationToken ct = default)
    {
        var cached = Volatile.Read(ref _cachedList);
        if (cached is not null)
        {
            return Task.FromResult(cached);
        }

        return LoadAndCacheAsync(ct);
    }

    private async Task<IReadOnlyList<ActiveProxyRecord>> LoadAndCacheAsync(CancellationToken ct)
    {
        await _cacheGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _cachedList) is { } cached)
            {
                return cached;
            }

            await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                SELECT id, agent_id, workspace_id, pid, started_utc, last_heartbeat_utc
                FROM active_proxies
                ORDER BY started_utc DESC;
                """;

            var results = new List<ActiveProxyRecord>();
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                results.Add(new ActiveProxyRecord(
                    Id: reader.GetString(0),
                    AgentId: reader.GetString(1),
                    WorkspaceId: reader.GetString(2),
                    Pid: reader.GetInt32(3),
                    StartedUtc: DateTimeOffset.Parse(reader.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                    LastHeartbeatUtc: DateTimeOffset.Parse(reader.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
            }

            var snapshot = results.ToArray();
            Volatile.Write(ref _cachedList, snapshot);
            return snapshot;
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    public async Task<int> PruneStaleAsync(DateTimeOffset staleBeforeUtc, CancellationToken ct = default)
    {
        await _cacheGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "DELETE FROM active_proxies WHERE last_heartbeat_utc < @stale_before;";
            cmd.Parameters.AddWithValue("@stale_before", staleBeforeUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            int pruned = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            if (pruned > 0)
            {
                Volatile.Write(ref _cachedList, null);
            }

            return pruned;
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    public void Dispose()
    {
        _cacheGate.Dispose();
    }
}
