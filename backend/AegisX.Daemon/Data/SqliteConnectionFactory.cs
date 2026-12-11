using AegisX.Daemon.Configuration;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using SQLitePCL;

namespace AegisX.Daemon.Data;

public sealed class SqliteConnectionFactory : IDisposable
{
    private static readonly HashSet<string> AllowedJournalModes = new(StringComparer.OrdinalIgnoreCase)
    {
        "WAL",
        "DELETE",
        "TRUNCATE",
        "PERSIST",
        "MEMORY",
        "OFF"
    };

    private static int _sqliteInitialized;

    private readonly string _connectionString;
    private readonly string _journalMode;
    private readonly bool _isInMemory;
    private readonly string? _databaseFilePath;
    private readonly SqliteConnection? _keepAliveConnection;
    private bool _disposed;

    static SqliteConnectionFactory()
    {
        EnsureSqliteInitialized();
    }

    public static void EnsureSqliteInitialized()
    {
        if (Interlocked.Exchange(ref _sqliteInitialized, 1) == 0)
        {
            Batteries_V2.Init();
        }
    }

    public SqliteConnectionFactory(IOptions<AegisOptions> options)
        : this(
            (options ?? throw new ArgumentNullException(nameof(options))).Value.Storage.GetExpandedTelemetryDatabasePath(),
            options.Value.Storage.JournalMode)
    {
    }

    public SqliteConnectionFactory(string databasePathOrConnectionString, string journalMode = "WAL")
    {
        EnsureSqliteInitialized();

        if (string.IsNullOrWhiteSpace(databasePathOrConnectionString))
        {
            throw new ArgumentException("Database path or connection string must not be empty.", nameof(databasePathOrConnectionString));
        }

        var normalizedMode = string.IsNullOrWhiteSpace(journalMode) ? "WAL" : journalMode.Trim().ToUpperInvariant();
        if (!AllowedJournalModes.Contains(normalizedMode))
        {
            throw new ArgumentException($"Unsupported SQLite journal mode '{journalMode}'.", nameof(journalMode));
        }

        _journalMode = normalizedMode;

        var expanded = Environment.ExpandEnvironmentVariables(databasePathOrConnectionString).Trim();
        if (string.Equals(expanded, ":memory:", StringComparison.OrdinalIgnoreCase))
        {
            _isInMemory = true;
            _connectionString = new SqliteConnectionStringBuilder
            {
                DataSource = $"aegisx_mem_{Guid.NewGuid():N}",
                Mode = SqliteOpenMode.Memory,
                Cache = SqliteCacheMode.Shared,
                Pooling = false
            }.ToString();

            _keepAliveConnection = new SqliteConnection(_connectionString);
            _keepAliveConnection.Open();
        }
        else if (expanded.StartsWith("Data Source=", StringComparison.OrdinalIgnoreCase))
        {
            var builder = new SqliteConnectionStringBuilder(expanded);
            _isInMemory = builder.Mode == SqliteOpenMode.Memory ||
                          string.Equals(builder.DataSource, ":memory:", StringComparison.OrdinalIgnoreCase);

            if (!_isInMemory && !string.IsNullOrWhiteSpace(builder.DataSource))
            {
                _databaseFilePath = Path.GetFullPath(builder.DataSource);
                builder.DataSource = _databaseFilePath;
                builder.Pooling = true;
            }

            _connectionString = builder.ToString();

            if (_isInMemory)
            {
                _keepAliveConnection = new SqliteConnection(_connectionString);
                _keepAliveConnection.Open();
            }
        }
        else
        {
            _isInMemory = false;
            _databaseFilePath = Path.GetFullPath(expanded);
            _connectionString = new SqliteConnectionStringBuilder
            {
                DataSource = _databaseFilePath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = true
            }.ToString();
        }
    }

    public string ConnectionString => _connectionString;
    public bool IsInMemory => _isInMemory;
    public string? DatabaseFilePath => _databaseFilePath;

    public async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!_isInMemory && !string.IsNullOrWhiteSpace(_databaseFilePath))
        {
            var directory = Path.GetDirectoryName(_databaseFilePath);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }
        }

        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);

        try
        {
            await using var pragmaCmd = connection.CreateCommand();
            pragmaCmd.CommandText = _isInMemory
                ? "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"
                : $"PRAGMA journal_mode = {_journalMode}; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
            await pragmaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _keepAliveConnection?.Dispose();
    }
}
