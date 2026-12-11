using System.Collections;
using Microsoft.Extensions.Configuration;

namespace AegisX.Daemon.Configuration;

/// <summary>
/// Maps flat <c>.env.example</c> environment variables onto hierarchical configuration keys
/// and expands <c>%VAR%</c> placeholders in configured storage and Serilog file sink paths.
/// </summary>
public static class AegisEnvironmentConfiguration
{
    public const string EnvPipeEndpoint = "AEGISX_PIPE_ENDPOINT";
    public const string EnvVaultDirectory = "AEGISX_VAULT_DIRECTORY";
    public const string EnvTelemetryDbPath = "AEGISX_TELEMETRY_DB_PATH";
    public const string EnvApprovalTimeoutSeconds = "AEGISX_APPROVAL_TIMEOUT_SECONDS";
    public const string EnvLogLevel = "AEGISX_LOG_LEVEL";

    private static readonly IReadOnlyDictionary<string, string> FlatVariableMappings =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [EnvPipeEndpoint] = $"{AegisOptions.SectionName}:NamedPipe:Endpoint",
            [EnvVaultDirectory] = $"{AegisOptions.SectionName}:Storage:VaultDirectory",
            [EnvTelemetryDbPath] = $"{AegisOptions.SectionName}:Storage:TelemetryDatabasePath",
            [EnvApprovalTimeoutSeconds] = $"{AegisOptions.SectionName}:NamedPipe:ApprovalTimeoutSeconds",
            [EnvLogLevel] = "Serilog:MinimumLevel:Default"
        };

    public static IConfigurationBuilder AddAegisEnvironmentOverrides(
        this IConfigurationBuilder builder,
        IReadOnlyDictionary<string, string?>? environmentVariables = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        var overrides = BuildOverrides(environmentVariables);
        if (overrides.Count > 0)
        {
            builder.AddInMemoryCollection(overrides);
        }

        return builder;
    }

    public static Dictionary<string, string?> BuildOverrides(
        IReadOnlyDictionary<string, string?>? environmentVariables = null)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        if (environmentVariables is not null)
        {
            foreach (var (envName, configKey) in FlatVariableMappings)
            {
                if (environmentVariables.TryGetValue(envName, out var value) &&
                    !string.IsNullOrWhiteSpace(value))
                {
                    result[configKey] = value.Trim();
                }
            }

            return result;
        }

        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key &&
                entry.Value is string value &&
                !string.IsNullOrWhiteSpace(value) &&
                FlatVariableMappings.TryGetValue(key, out var configKey))
            {
                result[configKey] = value.Trim();
            }
        }

        return result;
    }

    /// <summary>
    /// Expands <c>%VAR%</c> placeholders in Serilog <c>WriteTo:*:Args:path</c> keys so
    /// <c>appsettings.json</c> paths like <c>%LocalAppData%\AegisX\logs\daemon-.log</c> resolve cleanly.
    /// </summary>
    public static void ExpandSerilogFilePaths(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var writeToSection = configuration.GetSection("Serilog:WriteTo");
        foreach (var sinkSection in writeToSection.GetChildren())
        {
            var pathSection = sinkSection.GetSection("Args:path");
            if (!string.IsNullOrWhiteSpace(pathSection.Value))
            {
                var expanded = AegisOptions.ExpandPortablePath(pathSection.Value);
                var directory = Path.GetDirectoryName(expanded);
                if (!string.IsNullOrWhiteSpace(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                pathSection.Value = expanded;
            }
        }
    }
}
