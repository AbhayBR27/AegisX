using System.Text.Json;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;

namespace AegisX.Daemon.Data;

/// <summary>
/// Persists guarded workspace boundaries and default/edited guardrail rules into SQLite WAL
/// alongside <see cref="WorkspaceGuardrailStore"/> so boundaries and policies stay queryable and synchronized.
/// </summary>
public sealed class WorkspaceBoundaryRepository : IWorkspaceBoundaryRepository
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };
    private readonly SqliteConnectionFactory _connectionFactory;

    public WorkspaceBoundaryRepository(SqliteConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
    }

    public async Task UpsertWorkspaceAsync(ProjectWorkspace workspace, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        using var conn = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        using var tx = conn.BeginTransaction();

        var basicRulesJson = JsonSerializer.Serialize(
            ToolActionMapper.NormalizeBasicRules(workspace.BasicRules)
                .Select(p => new { tool = p.Tool, scope = p.Scope, decision = p.Decision.ToString() }),
            JsonOptions);

        using (var wsCmd = conn.CreateCommand())
        {
            wsCmd.Transaction = tx;
            wsCmd.CommandText = """
                INSERT INTO guarded_workspaces (id, name, canonical_path, guard_enabled, is_guard_attached, basic_rules_json, updated_utc)
                VALUES ($id, $name, $path, $enabled, $attached, $basicRules, $updatedUtc)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    canonical_path = excluded.canonical_path,
                    guard_enabled = excluded.guard_enabled,
                    is_guard_attached = excluded.is_guard_attached,
                    basic_rules_json = excluded.basic_rules_json,
                    updated_utc = excluded.updated_utc;
                """;
            wsCmd.Parameters.AddWithValue("$id", workspace.Id);
            wsCmd.Parameters.AddWithValue("$name", workspace.Name);
            wsCmd.Parameters.AddWithValue("$path", workspace.Path);
            wsCmd.Parameters.AddWithValue("$enabled", workspace.IsGuardAttached ? 1 : 0);
            wsCmd.Parameters.AddWithValue("$attached", workspace.IsGuardAttached ? 1 : 0);
            wsCmd.Parameters.AddWithValue("$basicRules", basicRulesJson);
            wsCmd.Parameters.AddWithValue("$updatedUtc", DateTimeOffset.UtcNow.ToString("O"));
            await wsCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        using (var delRules = conn.CreateCommand())
        {
            delRules.Transaction = tx;
            delRules.CommandText = "DELETE FROM guardrail_rules WHERE workspace_id = $wsId;";
            delRules.Parameters.AddWithValue("$wsId", workspace.Id);
            await delRules.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        foreach (var agent in workspace.Agents)
        {
            var pathJailJson = JsonSerializer.Serialize(agent.PathJailPatterns, JsonOptions);
            var shellRegexJson = JsonSerializer.Serialize(agent.ShellRegexPatterns, JsonOptions);

            foreach (var perm in agent.Permissions)
            {
                using var ruleCmd = conn.CreateCommand();
                ruleCmd.Transaction = tx;
                ruleCmd.CommandText = """
                    INSERT INTO guardrail_rules
                        (workspace_id, agent_id, agent_name, tool, scope, decision, path_jail_json, shell_regex_json, guard_attached)
                    VALUES
                        ($wsId, $agentId, $agentName, $tool, $scope, $decision, $pathJail, $shellRegex, $attached);
                    """;
                ruleCmd.Parameters.AddWithValue("$wsId", workspace.Id);
                ruleCmd.Parameters.AddWithValue("$agentId", agent.Id);
                ruleCmd.Parameters.AddWithValue("$agentName", agent.Name);
                ruleCmd.Parameters.AddWithValue("$tool", perm.Tool);
                ruleCmd.Parameters.AddWithValue("$scope", perm.Scope);
                ruleCmd.Parameters.AddWithValue("$decision", perm.Decision.ToString());
                ruleCmd.Parameters.AddWithValue("$pathJail", pathJailJson);
                ruleCmd.Parameters.AddWithValue("$shellRegex", shellRegexJson);
                ruleCmd.Parameters.AddWithValue("$attached", agent.GuardAttached ? 1 : 0);
                await ruleCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task DeleteWorkspaceAsync(string workspaceId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
        {
            return;
        }

        using var conn = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        using var tx = conn.BeginTransaction();

        using (var delRules = conn.CreateCommand())
        {
            delRules.Transaction = tx;
            delRules.CommandText = "DELETE FROM guardrail_rules WHERE workspace_id = $id;";
            delRules.Parameters.AddWithValue("$id", workspaceId);
            await delRules.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        using (var delWs = conn.CreateCommand())
        {
            delWs.Transaction = tx;
            delWs.CommandText = "DELETE FROM guarded_workspaces WHERE id = $id;";
            delWs.Parameters.AddWithValue("$id", workspaceId);
            await delWs.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }
}
