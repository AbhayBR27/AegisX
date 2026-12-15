using System.Security.Cryptography;
using System.Text;
using AegisX.Daemon.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Data;

/// <summary>
/// Manages a 256-bit SQLCipher encryption key sealed at rest using Windows DPAPI
/// (<see cref="DataProtectionScope.CurrentUser"/>) at <c>%LOCALAPPDATA%\AegisX\db.key.dpapi</c>.
/// The key is unwrapped once per process into a 64-character hex string to avoid per-query DPAPI overhead.
/// </summary>
public sealed class DbKeyProvider
{
    public const string DefaultKeyFileName = "db.key.dpapi";
    private const int KeyByteLength = 32;
    private static readonly byte[] AppEntropy = Encoding.UTF8.GetBytes("AegisX.Daemon.SQLCipher.Key.v1");

    private readonly object _sync = new();
    private readonly string? _keyFilePath;
    private readonly ILogger<DbKeyProvider> _logger;
    private string? _cachedHexKey;

    public DbKeyProvider(IOptions<AegisOptions> options, ILogger<DbKeyProvider>? logger = null)
        : this(
            ResolveDefaultKeyPath((options ?? throw new ArgumentNullException(nameof(options))).Value.Storage.GetExpandedTelemetryDatabasePath()),
            logger)
    {
    }

    public DbKeyProvider(string keyFilePath, ILogger<DbKeyProvider>? logger = null)
    {
        if (string.IsNullOrWhiteSpace(keyFilePath))
        {
            throw new ArgumentException("Key file path must not be empty.", nameof(keyFilePath));
        }

        _keyFilePath = Path.GetFullPath(Environment.ExpandEnvironmentVariables(keyFilePath.Trim()));
        _logger = logger ?? NullLogger<DbKeyProvider>.Instance;
    }

    private DbKeyProvider(byte[] explicitKeyBytes, ILogger<DbKeyProvider>? logger)
    {
        if (explicitKeyBytes is null || explicitKeyBytes.Length != KeyByteLength)
        {
            throw new ArgumentException($"SQLCipher raw key must be exactly {KeyByteLength} bytes.", nameof(explicitKeyBytes));
        }

        _keyFilePath = null;
        _logger = logger ?? NullLogger<DbKeyProvider>.Instance;
        _cachedHexKey = Convert.ToHexString(explicitKeyBytes);
    }

    public static DbKeyProvider CreateInMemory(byte[]? explicitKeyBytes = null, ILogger<DbKeyProvider>? logger = null)
    {
        if (explicitKeyBytes is not null)
        {
            return new DbKeyProvider(explicitKeyBytes, logger);
        }

        byte[] random = RandomNumberGenerator.GetBytes(KeyByteLength);
        try
        {
            return new DbKeyProvider(random, logger);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    public string? KeyFilePath => _keyFilePath;
    public bool WasKeyRecreatedOnCorrupt { get; private set; }
    public string? LastRecoveryWarning { get; private set; }

    public string GetOrCreateHexKey()
    {
        lock (_sync)
        {
            if (!string.IsNullOrEmpty(_cachedHexKey))
            {
                return _cachedHexKey;
            }

            if (string.IsNullOrWhiteSpace(_keyFilePath))
            {
                byte[] ephemeral = RandomNumberGenerator.GetBytes(KeyByteLength);
                try
                {
                    _cachedHexKey = Convert.ToHexString(ephemeral);
                    return _cachedHexKey;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(ephemeral);
                }
            }

            if (File.Exists(_keyFilePath))
            {
                byte[]? protectedBytes = null;
                byte[]? unprotected = null;
                try
                {
                    protectedBytes = File.ReadAllBytes(_keyFilePath);
                    unprotected = ProtectedData.Unprotect(protectedBytes, AppEntropy, DataProtectionScope.CurrentUser);
                    if (unprotected.Length != KeyByteLength)
                    {
                        throw new CryptographicException($"Invalid unsealed SQLCipher key length ({unprotected.Length} bytes).");
                    }

                    _cachedHexKey = Convert.ToHexString(unprotected);
                    return _cachedHexKey;
                }
                catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
                {
                    WasKeyRecreatedOnCorrupt = true;
                    LastRecoveryWarning = $"Failed unprotecting SQLCipher DPAPI key '{_keyFilePath}': {ex.Message}";
                    _logger.LogWarning(ex, "DPAPI key at '{KeyPath}' is unreadable or corrupt; quarantining and generating fresh key.", _keyFilePath);
                    QuarantineFile(_keyFilePath);
                }
                finally
                {
                    if (unprotected is not null)
                    {
                        CryptographicOperations.ZeroMemory(unprotected);
                    }
                    if (protectedBytes is not null)
                    {
                        CryptographicOperations.ZeroMemory(protectedBytes);
                    }
                }
            }

            _cachedHexKey = GenerateAndPersistNewKeyLocked(_keyFilePath);
            return _cachedHexKey;
        }
    }

    public string RotateKeyAfterCorruption()
    {
        lock (_sync)
        {
            if (string.IsNullOrWhiteSpace(_keyFilePath))
            {
                byte[] fresh = RandomNumberGenerator.GetBytes(KeyByteLength);
                try
                {
                    _cachedHexKey = Convert.ToHexString(fresh);
                    return _cachedHexKey;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(fresh);
                }
            }

            if (File.Exists(_keyFilePath))
            {
                QuarantineFile(_keyFilePath);
            }

            WasKeyRecreatedOnCorrupt = true;
            _cachedHexKey = GenerateAndPersistNewKeyLocked(_keyFilePath);
            return _cachedHexKey;
        }
    }

    private string GenerateAndPersistNewKeyLocked(string keyPath)
    {
        var dir = Path.GetDirectoryName(keyPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        byte[] raw = RandomNumberGenerator.GetBytes(KeyByteLength);
        byte[]? sealedBytes = null;
        string tmpPath = $"{keyPath}.{Guid.NewGuid():N}.tmp";

        try
        {
            sealedBytes = ProtectedData.Protect(raw, AppEntropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(tmpPath, sealedBytes);
            File.Move(tmpPath, keyPath, overwrite: true);
            return Convert.ToHexString(raw);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
            if (sealedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(sealedBytes);
            }

            try
            {
                if (File.Exists(tmpPath))
                {
                    File.Delete(tmpPath);
                }
            }
            catch
            {
            }
        }
    }

    internal static string ResolveDefaultKeyPath(string telemetryDbPath)
    {
        var fullDbPath = Path.GetFullPath(Environment.ExpandEnvironmentVariables(telemetryDbPath.Trim()));
        var dir = Path.GetDirectoryName(fullDbPath);
        if (string.IsNullOrWhiteSpace(dir))
        {
            dir = AegisX.Services.DaemonCleanExitState.ResolveStateDirectory();
        }

        return Path.Combine(dir, DefaultKeyFileName);
    }

    private void QuarantineFile(string filePath)
    {
        try
        {
            if (!File.Exists(filePath))
            {
                return;
            }

            string suffix = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
            string quarantinePath = $"{filePath}.corrupt.{suffix}";
            File.Move(filePath, quarantinePath, overwrite: true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to quarantine corrupt DPAPI key '{FilePath}'.", filePath);
        }
    }
}
