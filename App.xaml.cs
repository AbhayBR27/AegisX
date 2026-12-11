using System;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace AegisX;

public partial class App : Application
{
    private static int _exceptionHandlersRegistered;
    private static int _shutdownInitiated;

    public static DaemonLifecycleService DaemonLifecycle { get; private set; } = null!;
    public static AegisPipeClient PipeClient { get; private set; } = null!;
    public static WindowsNotificationService? NotificationService { get; private set; }
    public static MainViewModel ViewModel { get; private set; } = null!;
    public static MainWindow? MainWindowInstance { get; private set; }

    public App()
    {
        InitializeComponent();
        RegisterGlobalExceptionHandlers();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            DaemonLifecycle = new DaemonLifecycleService();
            PipeClient = new AegisPipeClient(DaemonLifecycle, clientVersion: "1.4.2");
            NotificationService = new WindowsNotificationService();
            NotificationService.Initialize();
            NotificationService.NotificationBodyActivated += () =>
            {
                var window = MainWindowInstance;
                window?.DispatcherQueue?.TryEnqueue(() =>
                {
                    try
                    {
                        if (window.AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter overlapped &&
                            overlapped.State == Microsoft.UI.Windowing.OverlappedPresenterState.Minimized)
                        {
                            overlapped.Restore();
                        }

                        window.AppWindow.Show();
                        window.Activate();
                        window.NavigateTo(Models.NavSection.AgentMonitor);
                    }
                    catch
                    {
                    }
                });
            };
            ViewModel = new MainViewModel(PipeClient, DaemonLifecycle, NotificationService);

            MainWindowInstance = new MainWindow(ViewModel);
            MainWindowInstance.Closed += (_, _) => ShutdownBackendSync();
            MainWindowInstance.Activate();

            // Non-blocking startup: auto-start/probe AegisX.Daemon and open IPC stream asynchronously.
            _ = ViewModel.InitializeBackendAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("AppLifecycle", "Fatal error during OnLaunched.", ex);
            throw;
        }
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

    public static void ShutdownBackendSync()
    {
        if (Interlocked.Exchange(ref _shutdownInitiated, 1) != 0)
        {
            return;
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
                // Dispose off the UI dispatcher to avoid synchronization-context deadlocks during window close.
                Task.Run(async () => await PipeClient.DisposeAsync().ConfigureAwait(false)).Wait(TimeSpan.FromMilliseconds(900));
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Timed out or failed disposing AegisPipeClient on exit.", ex);
        }

        try
        {
            DaemonLifecycle?.Dispose();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Error disposing DaemonLifecycleService on exit.", ex);
        }

        try
        {
            NotificationService?.Dispose();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Error disposing WindowsNotificationService on exit.", ex);
        }
    }

    public static ElementTheme EffectiveTheme
    {
        get
        {
            if (MainWindowInstance?.Content is FrameworkElement root)
            {
                return root.RequestedTheme == ElementTheme.Default
                    ? root.ActualTheme
                    : root.RequestedTheme;
            }

            return ElementTheme.Light;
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
}
