using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using AegisX.Views;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Microsoft.Windows.AppLifecycle;
using Windows.UI;
using Windows.UI.ViewManagement;

namespace AegisX;

public partial class App : Application
{
    private const string SingleInstanceKey = "AegisX.SingleInstance";

    private static int _exceptionHandlersRegistered;
    private static int _shutdownInitiated;
    private static volatile bool _isShuttingDown;

    private static DispatcherQueue? _uiDispatcher;
    private static UISettings? _uiSettings;
    private static TrayIconService? _trayIconService;
    private static TrayMenuWindow? _trayMenuWindow;

    public static bool IsShuttingDown => _isShuttingDown;

    public static DaemonLifecycleService DaemonLifecycle { get; private set; } = null!;
    public static AegisPipeClient PipeClient { get; private set; } = null!;
    public static WindowsNotificationService? NotificationService { get; private set; }
    public static StartupRegistrationService StartupService { get; private set; } = null!;
    public static MainViewModel ViewModel { get; private set; } = null!;
    public static MainWindow? MainWindowInstance { get; private set; }

    private static string StateDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "AegisX");

    public App()
    {
        InitializeComponent();
        RegisterGlobalExceptionHandlers();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            if (!TryAcquireSingleInstance())
            {
                Environment.Exit(0);
                return;
            }

            _uiDispatcher = DispatcherQueue.GetForCurrentThread();
            SaveDesktopExePathHint();

            StartupService = new StartupRegistrationService();
            StartupService.EnsureRegisteredForTaskManager();

            DaemonLifecycle = new DaemonLifecycleService();
            PipeClient = new AegisPipeClient(DaemonLifecycle, clientVersion: "1.4.2");
            NotificationService = new WindowsNotificationService();
            NotificationService.Initialize();
            NotificationService.NotificationBodyActivated += () =>
            {
                _uiDispatcher?.TryEnqueue(() => ShowOrRestoreMainWindow(NavSection.AgentMonitor));
            };

            ViewModel = new MainViewModel(PipeClient, DaemonLifecycle, NotificationService, StartupService);
            ViewModel.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName is nameof(MainViewModel.PipeConnected)
                    or nameof(MainViewModel.CliExecutionMode))
                {
                    _uiDispatcher?.TryEnqueue(() =>
                        _trayMenuWindow?.UpdateLiveState(ViewModel.PipeConnected, ViewModel.CliExecutionMode));
                }
            };

            InitializeSystemThemeListener();
            InitializeSystemTray();

            bool isStartupLaunch = IsHeadlessStartupLaunch();
            if (!isStartupLaunch)
            {
                ShowOrRestoreMainWindow();
            }

            // Non-blocking startup: start/connect AegisX.Daemon and open IPC stream asynchronously.
            _ = ViewModel.InitializeBackendAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("AppLifecycle", "Fatal error during OnLaunched.", ex);
            throw;
        }
    }

    private static bool TryAcquireSingleInstance()
    {
        try
        {
            var instance = AppInstance.FindOrRegisterForKey(SingleInstanceKey);
            if (!instance.IsCurrent)
            {
                try
                {
                    var currentArgs = AppInstance.GetCurrent().GetActivatedEventArgs();
                    instance.RedirectActivationToAsync(currentArgs).AsTask().GetAwaiter().GetResult();
                }
                catch
                {
                }

                return false;
            }

            instance.Activated += (_, _) =>
            {
                if (!_isShuttingDown)
                {
                    _uiDispatcher?.TryEnqueue(() => ShowOrRestoreMainWindow());
                }
            };

            return true;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Single-instance registration failed; continuing normally.", ex);
            return true;
        }
    }

    private static bool IsHeadlessStartupLaunch()
    {
        var cmdArgs = Environment.GetCommandLineArgs();
        return cmdArgs.Any(a =>
            string.Equals(a, "--startup", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "--background", StringComparison.OrdinalIgnoreCase));
    }

    private static void InitializeSystemTray()
    {
        CreateAndPrewarmTrayMenuWindow();

        _trayIconService = new TrayIconService(
            onDoubleClick: () => _uiDispatcher?.TryEnqueue(() => ShowOrRestoreMainWindow()),
            onContextMenuRequested: () =>
            {
                if (_uiDispatcher is not null)
                {
                    _uiDispatcher.TryEnqueue(ShowTrayContextMenu);
                }
                else
                {
                    ShowTrayContextMenu();
                }
            });
        _trayIconService.Initialize("AegisX — Developer Security Console");
    }

    private static TrayMenuWindow CreateAndPrewarmTrayMenuWindow()
    {
        var window = new TrayMenuWindow(
            onOpenApp: () => ShowOrRestoreMainWindow(),
            onOpenSettings: () => ShowOrRestoreMainWindow(NavSection.Settings),
            onSetCliMode: async mode =>
            {
                var (ok, err) = await ViewModel.SetCliExecutionModeAsync(mode).ConfigureAwait(true);
                if (!ok && !string.IsNullOrWhiteSpace(err))
                {
                    ViewModel.ReportNonFatalError(err);
                }
            },
            onExitApp: ShutdownApplicationAsync);

        window.Prewarm(ViewModel.AppTheme, ViewModel.PipeConnected, ViewModel.CliExecutionMode);
        _trayMenuWindow = window;
        return window;
    }

    private static void ShowTrayContextMenu()
    {
        if (_isShuttingDown || ViewModel is null)
        {
            return;
        }

        if (_uiDispatcher is not null && !_uiDispatcher.HasThreadAccess)
        {
            _uiDispatcher.TryEnqueue(ShowTrayContextMenu);
            return;
        }

        try
        {
            if (_trayMenuWindow is null || _trayMenuWindow.IsDisposed)
            {
                CreateAndPrewarmTrayMenuWindow();
            }

            _trayMenuWindow!.ShowAtCursor(ViewModel.AppTheme, ViewModel.PipeConnected, ViewModel.CliExecutionMode);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "ShowTrayContextMenu failed; attempting lazy rebuild.", ex);
            try
            {
                var rebuilt = CreateAndPrewarmTrayMenuWindow();
                rebuilt.ShowAtCursor(ViewModel.AppTheme, ViewModel.PipeConnected, ViewModel.CliExecutionMode);
            }
            catch (Exception retryEx)
            {
                AegisClientLogger.Error("TrayMenu", "Retry showing WinUI 3 tray menu failed.", retryEx);
            }
        }
    }

    public static void ShowOrRestoreMainWindow(NavSection? navigateTo = null)
    {
        if (_isShuttingDown || ViewModel is null)
        {
            return;
        }

        if (MainWindowInstance is null)
        {
            MainWindowInstance = new MainWindow(ViewModel);
        }

        if (MainWindowInstance.SystemBackdrop is not null)
        {
            MainWindowInstance.SystemBackdrop = null;
        }

        MainWindowInstance.ApplyTheme(ViewModel.AppTheme);
        if (navigateTo.HasValue)
        {
            MainWindowInstance.NavigateTo(navigateTo.Value);
        }

        MainWindowInstance.BringToForeground();
    }

    public static void RefreshTrayMenuTheme()
    {
        if (_isShuttingDown || ViewModel is null)
        {
            return;
        }

        _trayMenuWindow?.ApplyTheme(ViewModel.AppTheme);
    }

    private static void InitializeSystemThemeListener()
    {
        try
        {
            _uiSettings = new UISettings();
            _uiSettings.ColorValuesChanged += (_, _) =>
            {
                _uiDispatcher?.TryEnqueue(() =>
                {
                    if (_isShuttingDown || ViewModel is null)
                    {
                        return;
                    }

                    if (ViewModel.AppTheme == ElementTheme.Default)
                    {
                        MainWindowInstance?.ApplyTheme(ElementTheme.Default);
                        _trayMenuWindow?.ApplyTheme(ElementTheme.Default);
                    }
                });
            };
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Failed attaching UISettings system theme listener.", ex);
        }
    }

    public static async Task ShutdownApplicationAsync()
    {
        if (Interlocked.Exchange(ref _shutdownInitiated, 1) != 0)
        {
            return;
        }

        _isShuttingDown = true;

        try
        {
            _trayMenuWindow?.HideMenu();
        }
        catch
        {
        }

        try
        {
            if (PipeClient is not null)
            {
                await PipeClient.DisableForShutdownAsync().ConfigureAwait(false);
            }
            else
            {
                DaemonLifecycle?.DisableAutoRestart();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Error disabling pipe reconnect during shutdown.", ex);
        }

        try
        {
            if (DaemonLifecycle is not null)
            {
                await DaemonLifecycle.ShutdownAllSessionDaemonsAsync(PipeClient).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Error shutting down session daemons during exit.", ex);
        }

        void CompleteUiTeardown()
        {
            try
            {
                _trayIconService?.Dispose();
                _trayIconService = null;
            }
            catch
            {
            }

            try
            {
                _trayMenuWindow?.DestroyForShutdown();
                _trayMenuWindow = null;
            }
            catch
            {
            }

            try
            {
                NotificationService?.Dispose();
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("AppLifecycle", "Error disposing WindowsNotificationService on exit.", ex);
            }

            try
            {
                ViewModel?.Shutdown();
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("AppLifecycle", "Error shutting down MainViewModel.", ex);
            }

            try
            {
                if (PipeClient is not null)
                {
                    Task.Run(async () => await PipeClient.DisposeAsync().ConfigureAwait(false))
                        .Wait(TimeSpan.FromMilliseconds(600));
                }
            }
            catch
            {
            }

            try
            {
                DaemonLifecycle?.Dispose();
            }
            catch
            {
            }

            try
            {
                MainWindowInstance?.Close();
            }
            catch
            {
            }

            try
            {
                Current.Exit();
            }
            catch
            {
            }

            _ = Task.Run(async () =>
            {
                await Task.Delay(350).ConfigureAwait(false);
                Environment.Exit(0);
            });
        }

        if (_uiDispatcher is not null && !_uiDispatcher.HasThreadAccess)
        {
            var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _uiDispatcher.TryEnqueue(() =>
            {
                try { CompleteUiTeardown(); }
                finally { done.TrySetResult(true); }
            });
            await Task.WhenAny(done.Task, Task.Delay(TimeSpan.FromSeconds(1))).ConfigureAwait(false);
        }
        else
        {
            CompleteUiTeardown();
        }
    }

    public static void ShutdownBackendSync()
    {
        if (Interlocked.Exchange(ref _shutdownInitiated, 1) != 0)
        {
            return;
        }

        _isShuttingDown = true;
        try { _trayIconService?.Dispose(); _trayIconService = null; } catch { }
        try { _trayMenuWindow?.DestroyForShutdown(); _trayMenuWindow = null; } catch { }
        try { ViewModel?.Shutdown(); } catch { }

        try
        {
            if (PipeClient is not null)
            {
                Task.Run(async () => await PipeClient.DisableForShutdownAsync().ConfigureAwait(false)).Wait(TimeSpan.FromMilliseconds(500));
                Task.Run(async () => await PipeClient.DisposeAsync().ConfigureAwait(false)).Wait(TimeSpan.FromMilliseconds(600));
            }
        }
        catch
        {
        }

        try
        {
            DaemonLifecycle?.DisableAutoRestart();
            DaemonLifecycle?.ShutdownOwnedDaemon();
            DaemonLifecycle?.Dispose();
        }
        catch
        {
        }

        try { NotificationService?.Dispose(); } catch { }
    }

    private static void SaveDesktopExePathHint()
    {
        try
        {
            if (string.IsNullOrWhiteSpace(Environment.ProcessPath))
            {
                return;
            }

            Directory.CreateDirectory(StateDirectory);
            File.WriteAllText(
                Path.Combine(StateDirectory, "ui-exe-path.txt"),
                Environment.ProcessPath);
        }
        catch
        {
        }
    }

    public static void SaveThemePreference(ElementTheme theme)
    {
        try
        {
            Directory.CreateDirectory(StateDirectory);
            File.WriteAllText(Path.Combine(StateDirectory, "ui-theme.txt"), theme.ToString());
        }
        catch
        {
        }
    }

    public static ElementTheme LoadThemePreference()
    {
        try
        {
            var path = Path.Combine(StateDirectory, "ui-theme.txt");
            if (File.Exists(path))
            {
                var raw = File.ReadAllText(path).Trim();
                if (Enum.TryParse<ElementTheme>(raw, ignoreCase: true, out var parsed))
                {
                    return parsed;
                }
            }
        }
        catch
        {
        }

        return ElementTheme.Light;
    }

    public static bool IsEffectivelyDark(ElementTheme theme)
    {
        if (theme == ElementTheme.Dark)
        {
            return true;
        }

        if (theme == ElementTheme.Light)
        {
            return false;
        }

        try
        {
            var settings = _uiSettings ?? new UISettings();
            var bg = settings.GetColorValue(UIColorType.Background);
            int luminance = (bg.R * 299) + (bg.G * 587) + (bg.B * 114);
            return luminance < 128000;
        }
        catch
        {
            return Current.RequestedTheme == ApplicationTheme.Dark;
        }
    }

    public static ElementTheme EffectiveTheme
    {
        get
        {
            var selected = ViewModel?.AppTheme ?? LoadThemePreference();
            return IsEffectivelyDark(selected) ? ElementTheme.Dark : ElementTheme.Light;
        }
    }

    public static Brush GetThemeBrush(string key)
    {
        if (TryGetThemeResource(key, out Brush? brush) && brush is not null)
            return brush;

        return new SolidColorBrush(Colors.Transparent);
    }

    public static Color GetThemeColor(string key, Color fallback)
    {
        if (TryGetThemeResource(key, out Color color))
            return color;

        return fallback;
    }

    private static bool TryGetThemeResource<T>(string key, out T? value)
    {
        string themeKey = EffectiveTheme == ElementTheme.Dark ? "Dark" : "Light";

        if (TryFindInDictionary(Current.Resources, themeKey, key, out value))
            return true;

        if (Current.Resources.TryGetValue(key, out object? direct) && direct is T typedDirect)
        {
            value = typedDirect;
            return true;
        }

        value = default;
        return false;
    }

    private static bool TryFindInDictionary<T>(ResourceDictionary dict, string themeKey, string key, out T? value)
    {
        if (dict.ThemeDictionaries.TryGetValue(themeKey, out object? themeDictObj) &&
            themeDictObj is ResourceDictionary themeDict &&
            themeDict.TryGetValue(key, out object? found) &&
            found is T typed)
        {
            value = typed;
            return true;
        }

        for (int i = dict.MergedDictionaries.Count - 1; i >= 0; i--)
        {
            if (TryFindInDictionary(dict.MergedDictionaries[i], themeKey, key, out value))
                return true;
        }

        value = default;
        return false;
    }

    private void RegisterGlobalExceptionHandlers()
    {
        if (Interlocked.Exchange(ref _exceptionHandlersRegistered, 1) != 0)
        {
            return;
        }

        UnhandledException += OnAppUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => ShutdownBackendSync();
    }

    private void OnAppUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        var ex = e.Exception;
        AegisClientLogger.Error("GlobalUI", $"Unhandled UI exception: {e.Message}", ex);

        if (ex is OutOfMemoryException or StackOverflowException or AccessViolationException)
        {
            ShutdownBackendSync();
            return;
        }

        e.Handled = true;
        try
        {
            ViewModel?.ReportNonFatalError($"Recovered from unexpected error: {ex?.Message ?? e.Message}");
        }
        catch
        {
        }
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        AegisClientLogger.Warn("GlobalAsync", "Observed unobserved background task exception.", e.Exception);
        e.SetObserved();
    }

    private static void OnDomainUnhandledException(object sender, System.UnhandledExceptionEventArgs e)
    {
        var ex = e.ExceptionObject as Exception;
        AegisClientLogger.Error(
            "AppDomain",
            $"Unhandled AppDomain exception (IsTerminating={e.IsTerminating}).",
            ex);

        if (e.IsTerminating)
        {
            ShutdownBackendSync();
        }
    }
}
