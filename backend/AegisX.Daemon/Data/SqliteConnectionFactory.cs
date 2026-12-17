using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using AegisX.Daemon.Configuration;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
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

    private static readonly byte[] SqlitePlaintextHeader = Encoding.ASCII.GetBytes("SQLite format 3\0");
    private static readonly object KeyAppliedSentinel = new();
    private static int _sqliteInitialized;

    private readonly object _prepLock = new();
    private readonly ConditionalWeakTable<object, object> _keyedHandles = new();
    private readonly string _connectionString;
    private readonly string _journalMode;
    private readonly bool _isInMemory;
    private readonly string? _databaseFilePath;
    private readonly DbKeyProvider _keyProvider;
    private readonly ILogger<SqliteConnectionFactory> _logger;
    private readonly SqliteConnection? _keepAliveConnection;
    private bool _dbPrepared;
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

    public SqliteConnectionFactory(
        IOptions<AegisOptions> options,
        DbKeyProvider? keyProvider = null,
        ILogger<SqliteConnectionFactory>? logger = null)
        : this(
            (options ?? throw new ArgumentNullException(nameof(options))).Value.Storage.GetExpandedTelemetryDatabasePath(),
            options.Value.Storage.JournalMode,
            keyProvider,
            logger)
    {
    }

    public SqliteConnectionFactory(
        string databasePathOrConnectionString,
        string journalMode = "WAL",
        DbKeyProvider? keyProvider = null,
        ILogger<SqliteConnectionFactory>? logger = null)
    {
        EnsureSqliteInitialized();
        _logger = logger ?? NullLogger<SqliteConnectionFactory>.Instance;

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
            _keyProvider = keyProvider ?? DbKeyProvider.CreateInMemory();
            _connectionString = new SqliteConnectionStringBuilder
            {
                DataSource = $"aegisx_mem_{Guid.NewGuid():N}",
                Mode = SqliteOpenMode.Memory,
                Cache = SqliteCacheMode.Shared,
                Pooling = false
            }.ToString();

            _keepAliveConnection = new SqliteConnection(_connectionString);
            _keepAliveConnection.Open();
            ApplyKeyAndPragmasSync(_keepAliveConnection);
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
                _keyProvider = keyProvider ?? new DbKeyProvider(DbKeyProvider.ResolveDefaultKeyPath(_databaseFilePath));
            }
            else
            {
                _keyProvider = keyProvider ?? DbKeyProvider.CreateInMemory();
            }

            _connectionString = builder.ToString();

            if (_isInMemory)
            {
                _keepAliveConnection = new SqliteConnection(_connectionString);
                _keepAliveConnection.Open();
                ApplyKeyAndPragmasSync(_keepAliveConnection);
            }
        }
        else
        {
            _isInMemory = false;
            _databaseFilePath = Path.GetFullPath(expanded);
            _keyProvider = keyProvider ?? new DbKeyProvider(DbKeyProvider.ResolveDefaultKeyPath(_databaseFilePath));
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
    public string? KeyFilePath => _keyProvider.KeyFilePath;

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

            EnsureFileDatabasePrepared();
        }

        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);

        try
        {
            await ApplyKeyAndPragmasAsync(connection, ct).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private void ApplyKeyAndPragmasSync(SqliteConnection connection)
    {
        var handle = connection.Handle;
        bool needsKey = handle is null || !_keyedHandles.TryGetValue(handle, out _);
        if (!needsKey)
        {
            return;
        }

        string hexKey = _keyProvider.GetOrCreateHexKey();
        using var cmd = connection.CreateCommand();
        // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
        cmd.CommandText = _isInMemory
            ? $"PRAGMA key = \"x'{hexKey}'\"; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"
            : $"PRAGMA key = \"x'{hexKey}'\"; PRAGMA journal_mode = {_journalMode}; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
        cmd.ExecuteNonQuery();

        if (handle is not null)
        {
            _keyedHandles.AddOrUpdate(handle, KeyAppliedSentinel);
        }
    }

    private async Task ApplyKeyAndPragmasAsync(SqliteConnection connection, CancellationToken ct)
    {
        var handle = connection.Handle;
        bool needsKey = handle is null || !_keyedHandles.TryGetValue(handle, out _);
        if (!needsKey)
        {
            return;
        }

        string hexKey = _keyProvider.GetOrCreateHexKey();
        await using var cmd = connection.CreateCommand();
        // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
        cmd.CommandText = _isInMemory
            ? $"PRAGMA key = \"x'{hexKey}'\"; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"
            : $"PRAGMA key = \"x'{hexKey}'\"; PRAGMA journal_mode = {_journalMode}; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        if (handle is not null)
        {
            _keyedHandles.AddOrUpdate(handle, KeyAppliedSentinel);
        }
    }

    private void EnsureFileDatabasePrepared()
    {
        if (Volatile.Read(ref _dbPrepared))
        {
            return;
        }

        lock (_prepLock)
        {
            if (_dbPrepared || string.IsNullOrWhiteSpace(_databaseFilePath))
            {
                return;
            }

            string hexKey = _keyProvider.GetOrCreateHexKey();

            // If DPAPI unprotect failed and regenerated a brand-new key while an encrypted DB already existed,
            // quarantine the unreadable DB so startup recovers cleanly into a new encrypted database.
            if (_keyProvider.WasKeyRecreatedOnCorrupt && File.Exists(_databaseFilePath) && !IsPlaintextSqliteHeader(_databaseFilePath))
            {
                _logger.LogWarning("SQLCipher key was recreated after DPAPI error; quarantining unreadable database '{DbPath}'.", _databaseFilePath);
                QuarantineCorruptDatabaseFiles(_databaseFilePath);
            }

            if (File.Exists(_databaseFilePath) && IsPlaintextSqliteHeader(_databaseFilePath))
            {
                TryMigrateLegacyPlaintextDatabase(_databaseFilePath, hexKey);
            }

            // Probe encrypted DB readability; recover automatically if corrupt or key-mismatched (SQLite Error 26).
            if (File.Exists(_databaseFilePath) && new FileInfo(_databaseFilePath).Length > 0)
            {
                if (!VerifyEncryptedDatabaseReadable(_databaseFilePath, hexKey))
                {
                    _logger.LogWarning("Database '{DbPath}' failed SQLCipher verification (corrupt or mismatched key); quarantining and re-initializing cleanly.", _databaseFilePath);
                    SqliteConnection.ClearAllPools();
                    QuarantineCorruptDatabaseFiles(_databaseFilePath);
                    if (_keyProvider.KeyFilePath is not null)
                    {
                        _ = _keyProvider.RotateKeyAfterCorruption();
                    }
                }
            }

            _dbPrepared = true;
        }
    }

    private static bool IsPlaintextSqliteHeader(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < SqlitePlaintextHeader.Length)
            {
                return false;
            }

            Span<byte> header = stackalloc byte[SqlitePlaintextHeader.Length];
            int read = fs.Read(header);
            return read == SqlitePlaintextHeader.Length && header.SequenceEqual(SqlitePlaintextHeader);
        }
        catch
        {
            return false;
        }
    }

    private void TryMigrateLegacyPlaintextDatabase(string dbPath, string hexKey)
    {
        string backupPath = $"{dbPath}.pre-cipher.bak";
        string tmpEncPath = $"{dbPath}.enc.tmp";

        _logger.LogInformation("Legacy plaintext SQLite database detected at '{DbPath}'. Migrating to SQLCipher.", dbPath);

        try
        {
            SqliteConnection.ClearAllPools();

            string unpooledPlainConnStr = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false
            }.ToString();

            // 1. Flush any existing WAL pages into the main plaintext file first.
            using (var flushConn = new SqliteConnection(unpooledPlainConnStr))
            {
                flushConn.Open();
                using var ckpt = flushConn.CreateCommand();
                ckpt.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
                ckpt.ExecuteNonQuery();
            }

            SqliteConnection.ClearAllPools();

            // 2. Copy safety backup and ensure stale tmp encrypted file is cleared.
            File.Copy(dbPath, backupPath, overwrite: true);
            DeleteFileBestEffort(tmpEncPath);

            // 3. Export plaintext DB schema + rows into SQLCipher-encrypted temp file.
            string escapedTmp = tmpEncPath.Replace("'", "''", StringComparison.Ordinal);
            using (var exportConn = new SqliteConnection(unpooledPlainConnStr))
            {
                exportConn.Open();
                using var cmd = exportConn.CreateCommand();
                // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
                cmd.CommandText = $"""
                    ATTACH DATABASE '{escapedTmp}' AS encrypted KEY 'x''{hexKey}''';
                    SELECT sqlcipher_export('encrypted');
                    DETACH DATABASE encrypted;
                    """;
                cmd.ExecuteNonQuery();
            }

            SqliteConnection.ClearAllPools();

            // 4. Verify encrypted temp file opens with hexKey and passes quick_check.
            string tmpEncConnStr = new SqliteConnectionStringBuilder
            {
                DataSource = tmpEncPath,
                Mode = SqliteOpenMode.ReadWrite,
                Pooling = false
            }.ToString();
            using (var verifyConn = new SqliteConnection(tmpEncConnStr))
            {
                verifyConn.Open();
                using (var keyCmd = verifyConn.CreateCommand())
                {
                    // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
                    keyCmd.CommandText = $"PRAGMA key = \"x'{hexKey}'\";";
                    keyCmd.ExecuteNonQuery();
                }

                using (var verifyCmd = verifyConn.CreateCommand())
                {
                    verifyCmd.CommandText = "PRAGMA quick_check;";
                    var result = Convert.ToString(verifyCmd.ExecuteScalar());
                    if (!string.Equals(result, "ok", StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"SQLCipher quick_check failed after migration: '{result}'.");
                    }
                }
            }

            SqliteConnection.ClearAllPools();

            // 5. Remove stale WAL/SHM files and atomically swap encrypted DB into place.
            DeleteFileBestEffort($"{dbPath}-wal");
            DeleteFileBestEffort($"{dbPath}-shm");
            File.Move(tmpEncPath, dbPath, overwrite: true);
            DeleteFileBestEffort(backupPath);
            SqliteConnection.ClearAllPools();

            _logger.LogInformation("Successfully migrated '{DbPath}' to SQLCipher.", dbPath);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Legacy plaintext SQLite migration failed for '{DbPath}'; attempting backup restore.", dbPath);
            SqliteConnection.ClearAllPools();
            DeleteFileBestEffort(tmpEncPath);
            try
            {
                if (!File.Exists(dbPath) && File.Exists(backupPath))
                {
                    File.Move(backupPath, dbPath, overwrite: true);
                }
            }
            catch
            {
            }
        }
    }

    private bool VerifyEncryptedDatabaseReadable(string dbPath, string hexKey)
    {
        try
        {
            string probeConnStr = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadWrite,
                Pooling = false
            }.ToString();

            using var conn = new SqliteConnection(probeConnStr);
            conn.Open();
            using (var keyCmd = conn.CreateCommand())
            {
                // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
                keyCmd.CommandText = $"PRAGMA key = \"x'{hexKey}'\";";
                keyCmd.ExecuteNonQuery();
            }

            using (var probeCmd = conn.CreateCommand())
            {
                probeCmd.CommandText = "SELECT count(*) FROM sqlite_master;";
                _ = probeCmd.ExecuteScalar();
            }
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SQLCipher verification failed for '{DbPath}'.", dbPath);
            return false;
        }
    }

    private void QuarantineCorruptDatabaseFiles(string dbPath)
    {
        string suffix = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
        foreach (var path in new[] { dbPath, $"{dbPath}-wal", $"{dbPath}-shm" })
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Move(path, $"{path}.corrupt.{suffix}", overwrite: true);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed quarantining database artifact '{Path}'.", path);
            }
        }
    }

    private static void DeleteFileBestEffort(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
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
