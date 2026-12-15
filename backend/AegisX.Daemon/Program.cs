using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Infrastructure;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Native;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using AegisX.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Runtime.InteropServices; // Needed to connect a console window when using --console-log

namespace AegisX.Daemon;

public static class Program
{
    private const int AttachParentProcess = -1;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AllocConsole();

    public static async Task Main(string[] args)
    {
        bool enableConsoleLog = args.Any(a => string.Equals(a, "--console-log", StringComparison.OrdinalIgnoreCase));
        if (enableConsoleLog && !AttachConsole(AttachParentProcess))
        {
            AllocConsole();
        }

        SqliteConnectionFactory.EnsureSqliteInitialized();
        var mitigationReport = ProcessMitigationNative.ApplyDaemonStartupMitigations();

        using var daemonGlobalMutex = new Mutex(true, @"Local\AegisX.Daemon.SingleInstance", out bool daemonIsPrimary);
        if (!daemonIsPrimary)
        {
            Environment.Exit(0);
            return;
        }

        using var instanceMutex = new UserSingleInstanceMutex();
        if (!instanceMutex.TryAcquire())
        {
            Console.Error.WriteLine($"AegisX.Daemon is already running for current Windows user ({instanceMutex.MutexName}).");
            Environment.Exit(0);
            return;
        }

        // Remove any prior clean-exit pass-through marker as soon as this daemon instance takes ownership.
        DaemonCleanExitState.DeleteCleanExitMarker();

        var builder = Host.CreateApplicationBuilder(args);

        builder.Configuration.AddAegisEnvironmentOverrides();
        builder.ConfigureAegisSerilog(enableConsoleLog);

        builder.Services.Configure<HostOptions>(options =>
        {
            options.ShutdownTimeout = TimeSpan.FromMilliseconds(300);
        });

        builder.Services.AddWindowsService(options =>
        {
            options.ServiceName = "AegisX.Daemon";
        });

        builder.Services.AddAegisInfrastructure(builder.Configuration);

        // Policy, Approval, Workspace, Proxy, Discovery & Telemetry Services
        builder.Services.AddSingleton<HardenedPolicyEvaluator>();
        builder.Services.AddSingleton<IPolicyEvaluationService, PolicyEvaluationService>();
        builder.Services.AddSingleton<IApprovalQueueService, ApprovalQueueService>();
        builder.Services.AddSingleton<McpConfigWrapperService>();
        builder.Services.AddSingleton<IWorkspaceOsGuard, NtfsAgentGuardService>();
        builder.Services.AddSingleton<IAgentShimService, AgentShimService>();
        builder.Services.AddSingleton(sp => new WorkspaceClassFolderSyncService(
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<WorkspaceClassFolderSyncService>>(),
            syncGlobalAgyHooks: true));
        builder.Services.AddSingleton<IWorkspacePolicyService, WorkspacePolicyService>();
        builder.Services.AddSingleton<IProxyLifecycleService, ProxyLifecycleService>();
        builder.Services.AddSingleton<ITelemetryQueryService, TelemetryQueryService>();
        builder.Services.AddSingleton<KernelProcessGraphService>();
        builder.Services.AddSingleton<ProjectAttributionEngine>();
        builder.Services.AddSingleton<DesktopAppTaskTracker>();
        builder.Services.AddSingleton<IAgentDiscoveryService, AgentDiscoveryService>();
        builder.Services.AddSingleton<IProcessTokenInspector, ProcessTokenNative>();
        builder.Services.AddSingleton<IProcessExecutionController, ProcessControlNative>();
        builder.Services.AddSingleton<ICliExecutionGuardService, CliExecutionGuardService>();
        builder.Services.AddSingleton<StartupRegistrationService>();
        builder.Services.AddSingleton<DaemonShutdownCoordinator>();

        // Named Pipe IPC Broadcaster & Router
        builder.Services.AddSingleton<IpcEventBroadcaster>();
        builder.Services.AddSingleton<IIpcEventBroadcaster>(sp => sp.GetRequiredService<IpcEventBroadcaster>());
        builder.Services.AddSingleton<IIpcSubscriberRegistry>(sp => sp.GetRequiredService<IpcEventBroadcaster>());
        builder.Services.AddSingleton<IpcRequestRouter>();

        // Hosted Background Workers
        builder.Services.AddSingleton<ProjectFolderGuardWorker>();
        builder.Services.AddSingleton<IProjectFolderGuardWatcher>(sp => sp.GetRequiredService<ProjectFolderGuardWorker>());
        builder.Services.AddSingleton<AgentDiscoveryWorker>();
        builder.Services.AddHostedService<TelemetryAuditWriterWorker>();
        builder.Services.AddHostedService<NamedPipeIpcServerWorker>();
        builder.Services.AddHostedService<ProxyHeartbeatMonitorWorker>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<AgentDiscoveryWorker>());
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ProjectFolderGuardWorker>());

        using var host = builder.Build();

        var startupLogger = host.Services.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>().CreateLogger("AegisX.Daemon.Startup");
        if (!string.IsNullOrWhiteSpace(mitigationReport.Warning))
        {
            startupLogger.LogWarning("Startup process mitigation notice: {Warning}", mitigationReport.Warning);
        }

        await host.Services.GetRequiredService<SchemaBootstrapper>().EnsureInitializedAsync().ConfigureAwait(false);
        host.Services.GetRequiredService<IWorkspaceGuardrailStore>().WarmUp();
        var ruleCache = host.Services.GetRequiredService<IRuleSnapshotCache>();
        ruleCache.ReloadFromStore();
        await host.Services.GetRequiredService<ICliExecutionGuardService>().InitializeAsync().ConfigureAwait(false);

        var osGuard = host.Services.GetRequiredService<IWorkspaceOsGuard>();
        var aegisOptions = host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<AegisOptions>>().Value;
        var sqliteFactory = host.Services.GetRequiredService<SqliteConnectionFactory>();
        var localStateSecurity = host.Services.GetRequiredService<LocalStateSecurityService>();

        osGuard.ProtectStateDirectory(DaemonCleanExitState.ResolveStateDirectory());
        _ = localStateSecurity.ProtectSensitiveFilesAsync(
            aegisOptions.Storage.GetExpandedTelemetryDatabasePath(),
            sqliteFactory.KeyFilePath,
            aegisOptions.Storage.GetExpandedVaultDirectory());
        var initialWorkspaces = ruleCache.Current.Workspaces;
        if (!initialWorkspaces.IsDefaultOrEmpty && initialWorkspaces.Length > 0)
        {
            await osGuard.SyncAllWorkspacesAsync(initialWorkspaces).ConfigureAwait(false);
        }

        var shutdownCoordinator = host.Services.GetRequiredService<DaemonShutdownCoordinator>();
        var cliExecutionGuard = host.Services.GetRequiredService<ICliExecutionGuardService>();
        var discoveryWorker = host.Services.GetRequiredService<AgentDiscoveryWorker>();
        var lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
        using var stoppingRegistration = lifetime.ApplicationStopping.Register(() =>
        {
            try
            {
                cliExecutionGuard.BeginShutdown();
                discoveryWorker.StopForShutdown();
                shutdownCoordinator.ExecuteCleanShutdownAsync().GetAwaiter().GetResult();
            }
            catch
            {
            }
        });

        await host.RunAsync().ConfigureAwait(false);
    }
}
