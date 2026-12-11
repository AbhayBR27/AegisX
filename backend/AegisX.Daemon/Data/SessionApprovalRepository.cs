using System.Globalization;
using AegisX.Daemon.Contracts;

namespace AegisX.Daemon.Data;

public sealed class SessionApprovalRepository : ISessionApprovalRepository
{
    private readonly SqliteConnectionFactory _connectionFactory;

    public SessionApprovalRepository(SqliteConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
    }

    public async Task GrantAsync(
        string agentId,
        string tool,
        DateTimeOffset grantedUtc,
        DateTimeOffset? expiresUtc,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(agentId);
        ArgumentException.ThrowIfNullOrWhiteSpace(tool);

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO session_approvals (agent_id, tool, granted_utc, expires_utc)
            VALUES (@agent_id, @tool, @granted_utc, @expires_utc)
            ON CONFLICT(agent_id, tool) DO UPDATE SET
                granted_utc = excluded.granted_utc,
                expires_utc = excluded.expires_utc;
            """;

        cmd.Parameters.AddWithValue("@agent_id", agentId);
        cmd.Parameters.AddWithValue("@tool", tool);
        cmd.Parameters.AddWithValue("@granted_utc", grantedUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("@expires_utc", expiresUtc.HasValue
            ? expiresUtc.Value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)
            : DBNull.Value);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<bool> IsApprovedAsync(
        string agentId,
        string tool,
        DateTimeOffset utcNow,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(agentId) || string.IsNullOrWhiteSpace(tool))
        {
            return false;
        }

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT COUNT(1)
            FROM session_approvals
            WHERE agent_id = @agent_id
              AND tool = @tool
              AND (expires_utc IS NULL OR expires_utc > @now_utc);
            """;

        cmd.Parameters.AddWithValue("@agent_id", agentId);
        cmd.Parameters.AddWithValue("@tool", tool);
        cmd.Parameters.AddWithValue("@now_utc", utcNow.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

        var scalar = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return Convert.ToInt64(scalar, CultureInfo.InvariantCulture) > 0;
    }

    public async Task<IReadOnlySet<string>> GetApprovedToolsAsync(
        string agentId,
        DateTimeOffset utcNow,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT tool
            FROM session_approvals
            WHERE agent_id = @agent_id
              AND (expires_utc IS NULL OR expires_utc > @now_utc);
            """;

        cmd.Parameters.AddWithValue("@agent_id", agentId);
        cmd.Parameters.AddWithValue("@now_utc", utcNow.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

        var tools = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            tools.Add(reader.GetString(0));
        }

        return tools;
    }

    public async Task<int> RevokeForAgentAsync(string agentId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return 0;
        }

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM session_approvals WHERE agent_id = @agent_id;";
        cmd.Parameters.AddWithValue("@agent_id", agentId);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> PurgeExpiredAsync(DateTimeOffset utcNow, CancellationToken ct = default)
    {
        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            DELETE FROM session_approvals
            WHERE expires_utc IS NOT NULL AND expires_utc <= @now_utc;
            """;
        cmd.Parameters.AddWithValue("@now_utc", utcNow.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
