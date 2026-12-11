using System.Globalization;
using AegisX.Daemon.Contracts;

namespace AegisX.Daemon.Data;

public sealed class ActiveProxyRepository : IActiveProxyRepository
{
    private readonly SqliteConnectionFactory _connectionFactory;

    public ActiveProxyRepository(SqliteConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
    }

    public async Task UpsertAsync(ActiveProxyRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);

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

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            UPDATE active_proxies
            SET last_heartbeat_utc = @last_heartbeat_utc
            WHERE id = @id;
            """;
        cmd.Parameters.AddWithValue("@id", proxyId);
        cmd.Parameters.AddWithValue("@last_heartbeat_utc", lastHeartbeatUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
    }

    public async Task<bool> DeleteAsync(string proxyId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(proxyId))
        {
            return false;
        }

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM active_proxies WHERE id = @id;";
        cmd.Parameters.AddWithValue("@id", proxyId);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
    }

    public async Task<int> DeleteAllAsync(CancellationToken ct = default)
    {
        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM active_proxies;";
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ActiveProxyRecord>> ListAsync(CancellationToken ct = default)
    {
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

        return results;
    }

    public async Task<int> PruneStaleAsync(DateTimeOffset staleBeforeUtc, CancellationToken ct = default)
    {
        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM active_proxies WHERE last_heartbeat_utc < @stale_before;";
        cmd.Parameters.AddWithValue("@stale_before", staleBeforeUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
