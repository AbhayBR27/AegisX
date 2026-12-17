using System.Reflection;
using System.Text;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Data;

public sealed class SchemaBootstrapper
{
    public const string EmbeddedSchemaResourceName = "AegisX.Daemon.config.schema.sql";

    private readonly SqliteConnectionFactory _connectionFactory;
    private readonly ILogger<SchemaBootstrapper> _logger;

    public SchemaBootstrapper(
        SqliteConnectionFactory connectionFactory,
        ILogger<SchemaBootstrapper> logger)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public static string DefaultSchemaPath =>
        Path.Combine(AppContext.BaseDirectory, "config", "schema.sql");

    public static bool TryReadEmbeddedSchema(out string sqlText)
    {
        var assembly = typeof(SchemaBootstrapper).Assembly;
        using var stream = assembly.GetManifestResourceStream(EmbeddedSchemaResourceName);
        if (stream is null)
        {
            sqlText = string.Empty;
            return false;
        }

        using var reader = new StreamReader(stream, Encoding.UTF8);
        sqlText = reader.ReadToEnd();
        return !string.IsNullOrWhiteSpace(sqlText);
    }

    public async Task EnsureInitializedAsync(
        string? schemaFilePath = null,
        CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(schemaFilePath))
        {
            if (!File.Exists(schemaFilePath))
            {
                throw new FileNotFoundException($"SQLite schema file not found at '{schemaFilePath}'.", schemaFilePath);
            }

            var fileSql = await File.ReadAllTextAsync(schemaFilePath, ct).ConfigureAwait(false);
            await EnsureInitializedFromSqlAsync(fileSql, ct).ConfigureAwait(false);
            _logger.LogInformation("SQLite schema initialized from {SchemaPath}", schemaFilePath);
            return;
        }

        if (TryReadEmbeddedSchema(out var embeddedSql))
        {
            await EnsureInitializedFromSqlAsync(embeddedSql, ct).ConfigureAwait(false);
            _logger.LogInformation("SQLite schema initialized from embedded resource {ResourceName}", EmbeddedSchemaResourceName);
            return;
        }

        var fallbackPath = DefaultSchemaPath;
        if (!File.Exists(fallbackPath))
        {
            throw new FileNotFoundException(
                $"Embedded schema '{EmbeddedSchemaResourceName}' not found and fallback file missing at '{fallbackPath}'.",
                fallbackPath);
        }

        var fallbackSql = await File.ReadAllTextAsync(fallbackPath, ct).ConfigureAwait(false);
        await EnsureInitializedFromSqlAsync(fallbackSql, ct).ConfigureAwait(false);
        _logger.LogInformation("SQLite schema initialized from {SchemaPath}", fallbackPath);
    }

    public async Task EnsureInitializedFromSqlAsync(string sqlText, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(sqlText))
        {
            throw new ArgumentException("Schema SQL text must not be empty.", nameof(sqlText));
        }

        await using var connection = await _connectionFactory.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
        command.CommandText = sqlText;
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        await EnsureWorkspaceColumnsAsync(connection, ct).ConfigureAwait(false);
    }

    private static async Task EnsureWorkspaceColumnsAsync(Microsoft.Data.Sqlite.SqliteConnection connection, CancellationToken ct)
    {
        var existingCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var pragma = connection.CreateCommand())
        {
            pragma.CommandText = "PRAGMA table_info(guarded_workspaces);";
            await using var reader = await pragma.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (!reader.IsDBNull(1))
                {
                    existingCols.Add(reader.GetString(1));
                }
            }
        }

        if (!existingCols.Contains("is_guard_attached"))
        {
            await using var alterAttached = connection.CreateCommand();
            alterAttached.CommandText = "ALTER TABLE guarded_workspaces ADD COLUMN is_guard_attached INTEGER NOT NULL DEFAULT 1;";
            await alterAttached.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (!existingCols.Contains("basic_rules_json"))
        {
            await using var alterBasic = connection.CreateCommand();
            alterBasic.CommandText = "ALTER TABLE guarded_workspaces ADD COLUMN basic_rules_json TEXT NOT NULL DEFAULT '[]';";
            await alterBasic.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }
}
