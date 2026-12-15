using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Serilog;
using Serilog.Events;

namespace AegisX.Daemon.Infrastructure;

public static class InfrastructureServiceCollectionExtensions
{
    public static IServiceCollection AddAegisInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.AddOptions<AegisOptions>()
            .Configure(options =>
            {
                var section = configuration.GetSection(AegisOptions.SectionName);
                var secretPatternsSection = section.GetSection("PolicyEngine:ProtectedSecretPatterns");
                if (secretPatternsSection.Exists() && secretPatternsSection.GetChildren().Any())
                {
                    options.PolicyEngine.ProtectedSecretPatterns.Clear();
                }

                section.Bind(options);
            })
            .PostConfigure(options =>
            {
                options.Storage.VaultDirectory = options.Storage.GetExpandedVaultDirectory();
                options.Storage.TelemetryDatabasePath = options.Storage.GetExpandedTelemetryDatabasePath();
                options.Storage.LogsDirectory = options.Storage.GetExpandedLogsDirectory();
                options.Storage.JournalMode = string.IsNullOrWhiteSpace(options.Storage.JournalMode)
                    ? "WAL"
                    : options.Storage.JournalMode.Trim().ToUpperInvariant();
            })
            .ValidateOnStart();

        services.AddSingleton<IValidateOptions<AegisOptions>, AegisOptionsValidator>();

        services.Configure<HostOptions>(hostOptions =>
        {
            hostOptions.ShutdownTimeout = TimeSpan.FromSeconds(15);
        });

        services.AddSingleton<DbKeyProvider>();
        services.AddSingleton<SqliteConnectionFactory>();
        services.AddSingleton<SchemaBootstrapper>();
        services.AddSingleton<ITelemetryRepository, TelemetryRepository>();
        services.AddSingleton<TelemetryAuditChannel>();
        services.AddSingleton<ITelemetryAuditChannel>(sp => sp.GetRequiredService<TelemetryAuditChannel>());
        services.AddSingleton<ISessionApprovalRepository, SessionApprovalRepository>();
        services.AddSingleton<IActiveProxyRepository, ActiveProxyRepository>();
        services.AddSingleton<IWorkspaceBoundaryRepository, WorkspaceBoundaryRepository>();
        services.AddSingleton<IWorkspaceGuardrailStore, WorkspaceGuardrailStore>();
        services.AddSingleton<IRuleSnapshotCache, RuleSnapshotCache>();
        services.AddSingleton<LocalStateSecurityService>();
        services.AddSingleton<PipeSecurityFactory>();
        services.AddSingleton<IPipeCallerVerifier, NamedPipeCallerVerifier>();
        services.AddSingleton<DaemonHealthCheck>();
        services.AddSingleton<IDaemonHealthCheck>(sp => sp.GetRequiredService<DaemonHealthCheck>());

        return services;
    }

    public static IHostApplicationBuilder ConfigureAegisSerilog(
        this IHostApplicationBuilder builder,
        bool enableConsoleSink = false)
    {
        ArgumentNullException.ThrowIfNull(builder);

        AegisEnvironmentConfiguration.ExpandSerilogFilePaths(builder.Configuration);

        builder.Services.AddSerilog((_, loggerConfig) =>
        {
            ConfigureLoggerFromConfiguration(loggerConfig, builder.Configuration, enableConsoleSink);
        });

        return builder;
    }

    public static void ConfigureLoggerFromConfiguration(
        LoggerConfiguration loggerConfig,
        IConfiguration configuration,
        bool enableConsoleSink = false)
    {
        ArgumentNullException.ThrowIfNull(loggerConfig);
        ArgumentNullException.ThrowIfNull(configuration);

        var defaultLevelStr = configuration["Serilog:MinimumLevel:Default"];
        var defaultLevel = Enum.TryParse<LogEventLevel>(defaultLevelStr, ignoreCase: true, out var parsedDefault)
            ? parsedDefault
            : LogEventLevel.Information;

        loggerConfig.MinimumLevel.Is(defaultLevel);

        foreach (var overrideSection in configuration.GetSection("Serilog:MinimumLevel:Override").GetChildren())
        {
            if (Enum.TryParse<LogEventLevel>(overrideSection.Value, ignoreCase: true, out var overrideLevel))
            {
                loggerConfig.MinimumLevel.Override(overrideSection.Key, overrideLevel);
            }
        }

        loggerConfig.Enrich.FromLogContext();

        bool hasConsoleSink = false;
        bool hasFileSink = false;

        foreach (var sinkSection in configuration.GetSection("Serilog:WriteTo").GetChildren())
        {
            var sinkName = sinkSection["Name"];
            if (string.Equals(sinkName, "Console", StringComparison.OrdinalIgnoreCase))
            {
                if (enableConsoleSink)
                {
                    hasConsoleSink = true;
                    loggerConfig.WriteTo.Console();
                }
            }
            else if (string.Equals(sinkName, "File", StringComparison.OrdinalIgnoreCase))
            {
                hasFileSink = true;
                var rawPath = sinkSection["Args:path"] ?? @"%LocalAppData%\AegisX\logs\daemon-.log";
                var expandedPath = AegisOptions.ExpandPortablePath(rawPath);
                var directory = Path.GetDirectoryName(expandedPath);
                if (!string.IsNullOrWhiteSpace(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                var rollingStr = sinkSection["Args:rollingInterval"];
                var rolling = Enum.TryParse<RollingInterval>(rollingStr, ignoreCase: true, out var parsedRolling)
                    ? parsedRolling
                    : RollingInterval.Day;

                int? retainedLimit = int.TryParse(sinkSection["Args:retainedFileCountLimit"], out var parsedLimit)
                    ? parsedLimit
                    : 14;

                loggerConfig.WriteTo.File(
                    path: expandedPath,
                    rollingInterval: rolling,
                    retainedFileCountLimit: retainedLimit);
            }
        }

        if (enableConsoleSink && !hasConsoleSink)
        {
            loggerConfig.WriteTo.Console();
        }
        else if (!hasFileSink && !enableConsoleSink)
        {
            var fallbackPath = AegisOptions.ExpandPortablePath(@"%LocalAppData%\AegisX\logs\daemon-.log");
            var fallbackDir = Path.GetDirectoryName(fallbackPath);
            if (!string.IsNullOrWhiteSpace(fallbackDir))
            {
                Directory.CreateDirectory(fallbackDir);
            }
            loggerConfig.WriteTo.File(fallbackPath, rollingInterval: RollingInterval.Day, retainedFileCountLimit: 14);
        }
    }
}
