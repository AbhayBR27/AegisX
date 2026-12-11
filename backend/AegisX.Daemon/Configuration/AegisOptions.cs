namespace AegisX.Daemon.Configuration;

public sealed class AegisOptions
{
    public const string SectionName = "AegisX";

    public string ServiceVersion { get; set; } = "1.4.2";
    public NamedPipeOptions NamedPipe { get; set; } = new();
    public StorageOptions Storage { get; set; } = new();
    public PolicyEngineOptions PolicyEngine { get; set; } = new();
    public ProcessSupervisorOptions ProcessSupervisor { get; set; } = new();

    public static string GetPortableAppDataDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Environment.ExpandEnvironmentVariables("%LOCALAPPDATA%");
        }

        if (string.IsNullOrWhiteSpace(localAppData) || localAppData.Contains('%'))
        {
            localAppData = AppContext.BaseDirectory;
        }

        return Path.Combine(localAppData, "AegisX");
    }

    public static string ExpandPortablePath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        var trimmed = rawPath.Trim();
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            trimmed = trimmed.Replace("%LOCALAPPDATA%", localAppData, StringComparison.OrdinalIgnoreCase);
        }

        return Environment.ExpandEnvironmentVariables(trimmed).Trim();
    }
}

public sealed class NamedPipeOptions
{
    public string Endpoint { get; set; } = @"\\.\pipe\aegisx-mcp";
    public bool ScopeEndpointByUserSid { get; set; } = false;
    public int MaxConcurrentClients { get; set; } = 16;
    public bool RequireCurrentUserSidAcl { get; set; } = true;
    public int ApprovalTimeoutSeconds { get; set; } = 60;
    public bool FailClosedOnTimeout { get; set; } = true;
}

public sealed class StorageOptions
{
    public string VaultDirectory { get; set; } = @"%LocalAppData%\AegisX\guardrails";
    public string TelemetryDatabasePath { get; set; } = @"%LocalAppData%\AegisX\telemetry.db";
    public string LogsDirectory { get; set; } = @"%LocalAppData%\AegisX\logs";
    public string JournalMode { get; set; } = "WAL";
    public int TelemetryRetentionDays { get; set; } = 30;
    public int AuditChannelCapacity { get; set; } = 8192;
    public int AuditBatchSize { get; set; } = 64;
    public int AuditFlushIntervalMs { get; set; } = 50;

    public string GetExpandedVaultDirectory() =>
        AegisOptions.ExpandPortablePath(VaultDirectory);

    public string GetExpandedTelemetryDatabasePath() =>
        AegisOptions.ExpandPortablePath(TelemetryDatabasePath);

    public string GetExpandedLogsDirectory() =>
        AegisOptions.ExpandPortablePath(LogsDirectory);
}

public sealed class PolicyEngineOptions
{
    public static readonly IReadOnlyList<string> DefaultProtectedSecretPatterns =
    [
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*.pfx",
        "id_rsa*",
        "id_ed25519*",
        ".npmrc",
        ".pypirc",
        ".aws/credentials"
    ];

    public int RegexTimeoutMs { get; set; } = 100;
    public bool BlockAlternateDataStreams { get; set; } = true;
    public bool BlockDevicePaths { get; set; } = true;
    public bool ResolveSymlinksAndJunctions { get; set; } = true;
    public List<string> ProtectedSecretPatterns { get; set; } = [.. DefaultProtectedSecretPatterns];
}

public sealed class ProcessSupervisorOptions
{
    public bool UseWindowsJobObjects { get; set; } = true;
    public bool KillProcessTreeOnStop { get; set; } = true;
    public int HeartbeatIntervalSeconds { get; set; } = 5;
    public int HeartbeatTimeoutSeconds { get; set; } = 15;
}
