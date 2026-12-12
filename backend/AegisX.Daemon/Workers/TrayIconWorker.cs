using System.Drawing;
using System.Reflection;
using System.Windows.Forms;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Ipc;
using AegisX.Daemon.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Workers;

// This background worker creates and manages the icon in the Windows system tray (near the clock).
// Left double-click opens AegisX; right-click displays a themed WinUI 3 tray menu via AegisX.exe.
public sealed class TrayIconWorker : IHostedService, IDisposable
{
    private readonly DesktopAppLauncher _desktopLauncher;
    private readonly StartupRegistrationService _startupService;
    private readonly IIpcEventBroadcaster _broadcaster;
    private readonly IIpcSubscriberRegistry _subscriberRegistry;
    private readonly ILogger<TrayIconWorker> _logger;

    // A signal used to wait until the tray icon finishes setting up.
    private readonly ManualResetEventSlim _ready = new(false);

    // Windows tray icons must live on their own special UI thread.
    private Thread? _uiThread;
    private SynchronizationContext? _uiSyncContext;
    private ApplicationContext? _appContext;
    private NotifyIcon? _notifyIcon;
    private bool _disposed;

    public TrayIconWorker(
        DesktopAppLauncher desktopLauncher,
        StartupRegistrationService startupService,
        IIpcEventBroadcaster broadcaster,
        IIpcSubscriberRegistry subscriberRegistry,
        ILogger<TrayIconWorker> logger)
    {
        _desktopLauncher = desktopLauncher;
        _startupService = startupService;
        _broadcaster = broadcaster;
        _subscriberRegistry = subscriberRegistry;
        _logger = logger;
    }

    // Runs automatically when AegisX.Daemon starts.
    public Task StartAsync(CancellationToken cancellationToken)
    {
        // If there is no desktop screen (for example, inside an automated test), skip the tray icon.
        if (!Environment.UserInteractive)
        {
            _logger.LogInformation("Non-interactive session detected; skipping system tray icon.");
            return Task.CompletedTask;
        }

        // Create a dedicated thread for the tray icon so it does not block backend work.
        _uiThread = new Thread(RunTrayMessageLoop)
        {
            Name = "AegisX.TrayIconThread",
            IsBackground = true
        };

        // Windows requires tray icons to run in "STA" (Single-Threaded Apartment) mode.
        _uiThread.SetApartmentState(ApartmentState.STA);
        _uiThread.Start();

        // Wait up to 5 seconds for the tray icon to appear before continuing.
        _ready.Wait(TimeSpan.FromSeconds(5), cancellationToken);
        return Task.CompletedTask;
    }

    // Runs automatically when AegisX.Daemon is shutting down.
    public Task StopAsync(CancellationToken cancellationToken)
    {
        ShutdownTrayThread();
        return Task.CompletedTask;
    }

    // Sets up the tray icon and routes clicks to the WinUI 3 desktop client.
    private void RunTrayMessageLoop()
    {
        try
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            var syncContext = new WindowsFormsSynchronizationContext();
            SynchronizationContext.SetSynchronizationContext(syncContext);
            _uiSyncContext = syncContext;

            // Create the actual icon that appears in the Windows taskbar tray.
            // Do not attach a Win32 ContextMenuStrip; right-click renders a WinUI 3 themed popup instead.
            _notifyIcon = new NotifyIcon
            {
                Icon = LoadTrayIcon(),
                Text = "AegisX Security Daemon (Running)",
                Visible = true
            };

            _notifyIcon.DoubleClick += (_, _) => _desktopLauncher.OpenOrFocusDesktopApp();
            _notifyIcon.MouseUp += (_, e) =>
            {
                if (e.Button == MouseButtons.Right)
                {
                    var cursor = Control.MousePosition;
                    _ = ShowWinUiTrayMenuAsync(cursor.X, cursor.Y);
                }
            };

            _appContext = new ApplicationContext();
            _ready.Set();

            Application.Run(_appContext);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "System tray thread crashed.");
            _ready.Set();
        }
    }

    private async Task ShowWinUiTrayMenuAsync(int cursorX, int cursorY)
    {
        try
        {
            if (_subscriberRegistry.SubscriberCount > 0)
            {
                await _broadcaster.BroadcastAsync(
                    IpcMessageTypes.TrayMenuRequested,
                    new TrayMenuRequestedEvent(
                        cursorX,
                        cursorY,
                        _startupService.IsEnabled(),
                        DateTimeOffset.UtcNow),
                    CancellationToken.None).ConfigureAwait(false);

                if (_subscriberRegistry.SubscriberCount > 0)
                {
                    return;
                }
            }

            _desktopLauncher.LaunchTrayMenu(cursorX, cursorY);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed dispatching WinUI 3 tray menu request.");
        }
    }

    // Loads your aegis-logo.ico file that was embedded inside the exe.
    private static Icon LoadTrayIcon()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var resourceName = assembly.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith("aegis-logo.ico", StringComparison.OrdinalIgnoreCase));

        if (resourceName is not null)
        {
            using var stream = assembly.GetManifestResourceStream(resourceName);
            if (stream is not null)
                return new Icon(stream);
        }

        return SystemIcons.Shield;
    }

    // Safely hides and removes the tray icon so no "ghost icon" stays stuck in the taskbar.
    private void ShutdownTrayThread()
    {
        if (_uiSyncContext is not null)
        {
            _uiSyncContext.Post(_ =>
            {
                if (_notifyIcon is not null)
                {
                    _notifyIcon.Visible = false;
                    _notifyIcon.Dispose();
                    _notifyIcon = null;
                }

                _appContext?.ExitThread();
            }, null);
        }

        _uiThread?.Join(TimeSpan.FromSeconds(2));
    }

    // Cleanup method called automatically when the app exits.
    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        ShutdownTrayThread();
        _ready.Dispose();
    }
}
