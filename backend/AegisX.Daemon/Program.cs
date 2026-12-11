using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Data;
using AegisX.Daemon.Infrastructure;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Native;
using AegisX.Daemon.Services;
using AegisX.Daemon.Workers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace AegisX.Daemon;

public static class Program
{
    public static async Task Main(string[] args)
    {
        SqliteConnectionFactory.EnsureSqliteInitialized();

        using var instanceMutex = new UserSingleInstanceMutex();
        if (!instanceMutex.TryAcquire())
        {
            Console.Error.WriteLine($"AegisX.Daemon is already running for current Windows user ({instanceMutex.MutexName}).");
            return;
        }

        var builder = Host.CreateApplicationBuilder(args);

        builder.Configuration.AddAegisEnvironmentOverrides();
        bool enableConsoleLog = args.Any(a => string.Equals(a, "--console-log", StringComparison.OrdinalIgnoreCase));
        builder.ConfigureAegisSerilog(enableConsoleLog);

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

        // Named Pipe IPC Broadcaster & Router
        builder.Services.AddSingleton<IpcEventBroadcaster>();
        builder.Services.AddSingleton<IIpcEventBroadcaster>(sp => sp.GetRequiredService<IpcEventBroadcaster>());
        builder.Services.AddSingleton<IIpcSubscriberRegistry>(sp => sp.GetRequiredService<IpcEventBroadcaster>());
        builder.Services.AddSingleton<IpcRequestRouter>();

        // Hosted Background Workers
        builder.Services.AddSingleton<ProjectFolderGuardWorker>();
        builder.Services.AddSingleton<IProjectFolderGuardWatcher>(sp => sp.GetRequiredService<ProjectFolderGuardWorker>());
        builder.Services.AddHostedService<TelemetryAuditWriterWorker>();
        builder.Services.AddHostedService<NamedPipeIpcServerWorker>();
        builder.Services.AddHostedService<ProxyHeartbeatMonitorWorker>();
        builder.Services.AddHostedService<AgentDiscoveryWorker>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ProjectFolderGuardWorker>());

        using var host = builder.Build();

        await host.Services.GetRequiredService<SchemaBootstrapper>().EnsureInitializedAsync().ConfigureAwait(false);
        host.Services.GetRequiredService<IWorkspaceGuardrailStore>().WarmUp();
        var ruleSnapshot = host.Services.GetRequiredService<IRuleSnapshotCache>().ReloadFromStore();
        await host.Services.GetRequiredService<IWorkspaceOsGuard>()
            .SyncAllWorkspacesAsync(ruleSnapshot.Workspaces)
            .ConfigureAwait(false);
        await host.Services.GetRequiredService<IAgentShimService>()
            .EnsureShimsSynchronizedAsync()
            .ConfigureAwait(false);
        await host.Services.GetRequiredService<ICliExecutionGuardService>().InitializeAsync().ConfigureAwait(false);

        await host.RunAsync().ConfigureAwait(false);
    }
}
