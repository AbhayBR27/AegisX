using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using AegisX.Daemon.Contracts;
using AegisX.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using WinRT;

namespace AegisX;

public static class Program
{
    private const string SingleInstanceMutexName = @"Local\AegisX.Desktop.SingleInstance";
    public const string ActivationPipeBaseName = "aegisx-ui-activation";

    private static Mutex? _singleInstanceMutex;

    [STAThread]
    public static void Main(string[] args)
    {
        // Always scrub any orphaned out-of-process COM/AppNotification LocalServer32 activators
        // so Windows WpnUserService never respawns AegisX.exe after exit.
        WindowsNotificationService.CleanupAllAegisCustomActivators();

        bool createdNew;
        try
        {
            _singleInstanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out createdNew);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Failed creating single-instance mutex; continuing cautiously.", ex);
            createdNew = true;
        }

        bool isToastActivation = HasToastActivationArgs(args);
        bool isStartupOnly = IsStartupOnlyArgs(args) && !isToastActivation;

        if (createdNew)
        {
            if (isToastActivation)
            {
                // App was exited cleanly; never respawn UI or Daemon on stale Windows toast/COM activations.
                ReleaseSingleInstanceMutex();
                Environment.Exit(0);
                return;
            }

            WindowsNotificationService.EnsureProcessAppUserModelIdEarly();
            ComWrappersSupport.InitializeComWrappers();
            Application.Start(p =>
            {
                var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
                SynchronizationContext.SetSynchronizationContext(context);
                _ = new App();
            });
            ReleaseSingleInstanceMutex();
            return;
        }

        // Secondary launch while primary AegisX.exe is already running:
        try
        {
            if (isStartupOnly)
            {
                Environment.Exit(0);
                return;
            }

            var command = isToastActivation ? "toast-activate" : "show-window";
            var joinedArgs = args is { Length: > 0 } ? string.Join(" ", args) : string.Empty;
            TryForwardActivationToPrimary(command, joinedArgs);
        }
        finally
        {
            ReleaseSingleInstanceMutex();
            Environment.Exit(0);
        }
    }

    public static void ReleaseSingleInstanceMutex()
    {
        var mutex = Interlocked.Exchange(ref _singleInstanceMutex, null);
        if (mutex is null)
        {
            return;
        }

        try { mutex.ReleaseMutex(); } catch { }
        try { mutex.Dispose(); } catch { }
    }

    private static bool HasToastActivationArgs(string[]? args)
    {
        if (args is null || args.Length == 0)
        {
            return false;
        }

        string joined = string.Join(" ", args);
        if (args.Any(a =>
                a.Contains("-Embedding", StringComparison.OrdinalIgnoreCase) ||
                a.Contains("-ToastActivated", StringComparison.OrdinalIgnoreCase) ||
                a.Contains("AppNotificationActivated", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return joined.Contains("action=", StringComparison.OrdinalIgnoreCase) &&
               joined.Contains("requestId=", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsStartupOnlyArgs(string[]? args)
    {
        if (args is null || args.Length == 0)
        {
            return false;
        }

        return args.Any(a =>
            string.Equals(a, "--startup", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "--background", StringComparison.OrdinalIgnoreCase));
    }

    private static void TryForwardActivationToPrimary(string command, string argsText)
    {
        try
        {
            string endpoint = PipeEndpointHelper.ResolveEndpoint(ActivationPipeBaseName, scopeByUserSid: true);
            string pipeName = PipeEndpointHelper.ExtractPipeName(endpoint);

            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.None);
            client.Connect(500);

            string json = JsonSerializer.Serialize(new { command, args = argsText });
            byte[] bytes = Encoding.UTF8.GetBytes(json + "\n");
            client.Write(bytes, 0, bytes.Length);
            client.Flush();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", $"Failed forwarding secondary instance activation ('{command}') to primary.", ex);
        }
    }
}
