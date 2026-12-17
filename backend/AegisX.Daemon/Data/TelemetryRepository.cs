using System.Globalization;
using System.Text;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using Microsoft.Data.Sqlite;

namespace AegisX.Daemon.Data;

public sealed class TelemetryRepository : ITelemetryRepository
{
    private const string InsertSql = """
        INSERT INTO telemetry_calls (
            id,
            timestamp_utc,
            decision,
            is_from_ask_prompt,
            workspace_id,
            agent_id,
            agent_name,
            project_name,
            tool,
            arguments,
            triggered_rule,
            argument_label
        ) VALUES (
            @id,
            @timestamp_utc,
            @decision,
            @is_from_ask_prompt,
            @workspace_id,
            @agent_id,
            @agent_name,
            @project_name,
            @tool,
            @arguments,
            @triggered_rule,
            @argument_label
        );
        """;

    private readonly SqliteConnectionFactory _connectionFactory;

    public TelemetryRepository(SqliteConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
    }

    public async Task InsertAsync(TelemetryCallRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
        cmd.CommandText = InsertSql;
        BindInsertParameters(cmd, record);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> InsertBatchAsync(IReadOnlyList<TelemetryCallRecord> records, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(records);
        if (records.Count == 0)
        {
            return 0;
        }

        if (records.Count == 1)
        {
            await InsertAsync(records[0], ct).ConfigureAwait(false);
            return 1;
        }

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = (SqliteTransaction)transaction;
        // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
        cmd.CommandText = InsertSql;

        var pId = cmd.Parameters.Add("@id", SqliteType.Text);
        var pTimestamp = cmd.Parameters.Add("@timestamp_utc", SqliteType.Text);
        var pDecision = cmd.Parameters.Add("@decision", SqliteType.Text);
        var pAsk = cmd.Parameters.Add("@is_from_ask_prompt", SqliteType.Integer);
        var pWorkspaceId = cmd.Parameters.Add("@workspace_id", SqliteType.Text);
        var pAgentId = cmd.Parameters.Add("@agent_id", SqliteType.Text);
        var pAgentName = cmd.Parameters.Add("@agent_name", SqliteType.Text);
        var pProjectName = cmd.Parameters.Add("@project_name", SqliteType.Text);
        var pTool = cmd.Parameters.Add("@tool", SqliteType.Text);
        var pArguments = cmd.Parameters.Add("@arguments", SqliteType.Text);
        var pTriggeredRule = cmd.Parameters.Add("@triggered_rule", SqliteType.Text);
        var pArgumentLabel = cmd.Parameters.Add("@argument_label", SqliteType.Text);

        await cmd.PrepareAsync(ct).ConfigureAwait(false);

        int inserted = 0;
        foreach (var record in records)
        {
            pId.Value = record.Id;
            pTimestamp.Value = record.TimestampUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
            pDecision.Value = record.Decision.ToString();
            pAsk.Value = record.IsFromAskPrompt ? 1 : 0;
            pWorkspaceId.Value = record.WorkspaceId;
            pAgentId.Value = (object?)record.AgentId ?? DBNull.Value;
            pAgentName.Value = record.AgentName;
            pProjectName.Value = record.ProjectName;
            pTool.Value = record.Tool;
            pArguments.Value = record.Arguments;
            pTriggeredRule.Value = record.TriggeredRule;
            pArgumentLabel.Value = record.ArgumentLabel;

            inserted += await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await transaction.CommitAsync(ct).ConfigureAwait(false);
        return inserted;
    }

    public async Task<IReadOnlyList<TelemetryCallRecord>> QueryAsync(
        TelemetryFilter filter,
        string? query,
        int limit,
        CancellationToken ct = default)
    {
        int clampedLimit = Math.Clamp(limit, 1, 5000);
        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();

        var sql = new StringBuilder("""
            SELECT
                id,
                timestamp_utc,
                decision,
                is_from_ask_prompt,
                workspace_id,
                agent_id,
                agent_name,
                project_name,
                tool,
                arguments,
                triggered_rule,
                argument_label
            FROM telemetry_calls
            WHERE 1 = 1
            """);

        if (filter != TelemetryFilter.All)
        {
            sql.Append(" AND decision = @decision");
            cmd.Parameters.AddWithValue("@decision", filter.ToString());
        }

        if (!string.IsNullOrWhiteSpace(query))
        {
            var pattern = $"%{EscapeLikePattern(query.Trim().ToLowerInvariant())}%";
            sql.Append("""
                 AND (
                    LOWER(tool) LIKE @q ESCAPE '\' OR
                    LOWER(arguments) LIKE @q ESCAPE '\' OR
                    LOWER(agent_name) LIKE @q ESCAPE '\' OR
                    LOWER(triggered_rule) LIKE @q ESCAPE '\' OR
                    LOWER(project_name) LIKE @q ESCAPE '\'
                )
                """);
            cmd.Parameters.AddWithValue("@q", pattern);
        }

        sql.Append(" ORDER BY timestamp_utc DESC LIMIT @limit;");
        cmd.Parameters.AddWithValue("@limit", clampedLimit);
        cmd.CommandText = sql.ToString();

        var results = new List<TelemetryCallRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var timestampStr = reader.GetString(1);
            var decisionStr = reader.GetString(2);

            results.Add(new TelemetryCallRecord(
                Id: reader.GetString(0),
                TimestampUtc: DateTimeOffset.Parse(timestampStr, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                Decision: Enum.Parse<TelemetryDecision>(decisionStr, ignoreCase: true),
                IsFromAskPrompt: reader.GetInt32(3) != 0,
                WorkspaceId: reader.GetString(4),
                AgentId: reader.IsDBNull(5) ? null : reader.GetString(5),
                AgentName: reader.GetString(6),
                ProjectName: reader.GetString(7),
                Tool: reader.GetString(8),
                Arguments: reader.GetString(9),
                TriggeredRule: reader.GetString(10),
                ArgumentLabel: reader.GetString(11)));
        }

        return results;
    }

    public async Task<(int Allowed24h, int Blocked24h)> GetKpis24hAsync(
        DateTimeOffset utcNow,
        CancellationToken ct = default)
    {
        var windowStart = utcNow.AddHours(-24).UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        var windowEnd = utcNow.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT
                COALESCE(SUM(CASE WHEN decision IN ('Allowed', 'Approved') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN decision = 'Blocked' THEN 1 ELSE 0 END), 0)
            FROM telemetry_calls
            WHERE timestamp_utc >= @start_utc AND timestamp_utc <= @end_utc;
            """;
        cmd.Parameters.AddWithValue("@start_utc", windowStart);
        cmd.Parameters.AddWithValue("@end_utc", windowEnd);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return (reader.GetInt32(0), reader.GetInt32(1));
        }

        return (0, 0);
    }

    public async Task<int> PruneOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken ct = default)
    {
        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM telemetry_calls WHERE timestamp_utc < @cutoff_utc;";
        cmd.Parameters.AddWithValue("@cutoff_utc", cutoffUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static void BindInsertParameters(SqliteCommand cmd, TelemetryCallRecord record)
    {
        cmd.Parameters.AddWithValue("@id", record.Id);
        cmd.Parameters.AddWithValue("@timestamp_utc", record.TimestampUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("@decision", record.Decision.ToString());
        cmd.Parameters.AddWithValue("@is_from_ask_prompt", record.IsFromAskPrompt ? 1 : 0);
        cmd.Parameters.AddWithValue("@workspace_id", record.WorkspaceId);
        cmd.Parameters.AddWithValue("@agent_id", (object?)record.AgentId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@agent_name", record.AgentName);
        cmd.Parameters.AddWithValue("@project_name", record.ProjectName);
        cmd.Parameters.AddWithValue("@tool", record.Tool);
        cmd.Parameters.AddWithValue("@arguments", record.Arguments);
        cmd.Parameters.AddWithValue("@triggered_rule", record.TriggeredRule);
        cmd.Parameters.AddWithValue("@argument_label", record.ArgumentLabel);
    }

    private static string EscapeLikePattern(string input) =>
        input.Replace(@"\", @"\\", StringComparison.Ordinal)
             .Replace("%", @"\%", StringComparison.Ordinal)
             .Replace("_", @"\_", StringComparison.Ordinal);
}
