using AegisX.Daemon.Contracts;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Configuration;

public sealed class AegisOptionsValidator : IValidateOptions<AegisOptions>
{
    private static readonly HashSet<string> ValidJournalModes = new(StringComparer.OrdinalIgnoreCase)
    {
        "WAL",
        "DELETE",
        "TRUNCATE",
        "PERSIST",
        "MEMORY",
        "OFF"
    };

    public ValidateOptionsResult Validate(string? name, AegisOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail("AegisX configuration section is missing.");
        }

        var failures = new List<string>();

        if (string.IsNullOrWhiteSpace(options.ServiceVersion))
        {
            failures.Add("AegisX:ServiceVersion must not be empty.");
        }

        if (options.NamedPipe is null)
        {
            failures.Add("AegisX:NamedPipe section must not be null.");
        }
        else
        {
            if (!PipeEndpointHelper.TryExtractPipeName(options.NamedPipe.Endpoint, out _, out var pipeError))
            {
                failures.Add($"AegisX:NamedPipe:Endpoint is invalid: {pipeError}");
            }

            if (options.NamedPipe.MaxConcurrentClients is < 1 or > 256)
            {
                failures.Add("AegisX:NamedPipe:MaxConcurrentClients must be between 1 and 256.");
            }

            if (options.NamedPipe.ApprovalTimeoutSeconds is < 1 or > 3600)
            {
                failures.Add("AegisX:NamedPipe:ApprovalTimeoutSeconds must be between 1 and 3600.");
            }
        }

        if (options.Storage is null)
        {
            failures.Add("AegisX:Storage section must not be null.");
        }
        else
        {
            if (string.IsNullOrWhiteSpace(options.Storage.VaultDirectory))
            {
                failures.Add("AegisX:Storage:VaultDirectory must not be empty.");
            }
            else
            {
                var vaultDir = options.Storage.GetExpandedVaultDirectory();
                if (!IsValidPath(vaultDir))
                {
                    failures.Add($"AegisX:Storage:VaultDirectory '{vaultDir}' is not a valid path.");
                }
            }

            if (string.IsNullOrWhiteSpace(options.Storage.TelemetryDatabasePath))
            {
                failures.Add("AegisX:Storage:TelemetryDatabasePath must not be empty.");
            }
            else
            {
                var dbPath = options.Storage.GetExpandedTelemetryDatabasePath();
                if (!IsSpecialSqliteTarget(dbPath) && !IsValidPath(dbPath))
                {
                    failures.Add($"AegisX:Storage:TelemetryDatabasePath '{dbPath}' is not a valid path.");
                }
            }

            var logsDir = options.Storage.GetExpandedLogsDirectory();
            if (string.IsNullOrWhiteSpace(logsDir) || !IsValidPath(logsDir))
            {
                failures.Add($"AegisX:Storage:LogsDirectory '{logsDir}' is not a valid path.");
            }

            if (string.IsNullOrWhiteSpace(options.Storage.JournalMode) ||
                !ValidJournalModes.Contains(options.Storage.JournalMode.Trim()))
            {
                failures.Add("AegisX:Storage:JournalMode must be one of: WAL, DELETE, TRUNCATE, PERSIST, MEMORY, OFF.");
            }

            if (options.Storage.TelemetryRetentionDays < 1)
            {
                failures.Add("AegisX:Storage:TelemetryRetentionDays must be at least 1.");
            }

            if (options.Storage.AuditChannelCapacity is < 64 or > 1_000_000)
            {
                failures.Add("AegisX:Storage:AuditChannelCapacity must be between 64 and 1000000.");
            }

            if (options.Storage.AuditBatchSize is < 1 or > 2048)
            {
                failures.Add("AegisX:Storage:AuditBatchSize must be between 1 and 2048.");
            }

            if (options.Storage.AuditFlushIntervalMs is < 5 or > 5000)
            {
                failures.Add("AegisX:Storage:AuditFlushIntervalMs must be between 5 and 5000.");
            }
        }

        if (options.PolicyEngine is null)
        {
            failures.Add("AegisX:PolicyEngine section must not be null.");
        }
        else
        {
            if (options.PolicyEngine.RegexTimeoutMs is < 10 or > 5000)
            {
                failures.Add("AegisX:PolicyEngine:RegexTimeoutMs must be between 10 and 5000.");
            }
        }

        if (options.ProcessSupervisor is null)
        {
            failures.Add("AegisX:ProcessSupervisor section must not be null.");
        }
        else
        {
            if (options.ProcessSupervisor.HeartbeatIntervalSeconds < 1)
            {
                failures.Add("AegisX:ProcessSupervisor:HeartbeatIntervalSeconds must be at least 1.");
            }

            if (options.ProcessSupervisor.HeartbeatTimeoutSeconds < options.ProcessSupervisor.HeartbeatIntervalSeconds)
            {
                failures.Add("AegisX:ProcessSupervisor:HeartbeatTimeoutSeconds must be >= HeartbeatIntervalSeconds.");
            }
        }

        return failures.Count > 0
            ? ValidateOptionsResult.Fail(failures)
            : ValidateOptionsResult.Success;
    }

    private static bool IsSpecialSqliteTarget(string dbPath) =>
        string.Equals(dbPath, ":memory:", StringComparison.OrdinalIgnoreCase) ||
        dbPath.StartsWith("Data Source=", StringComparison.OrdinalIgnoreCase);

    private static bool IsValidPath(string path)
    {
        if (path.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            return false;
        }

        try
        {
            _ = Path.GetFullPath(path);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
