using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using AegisX.Views;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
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
    private static TrayParentGuardPopupWindow? _activeTrayParentGuardPopup;
    private static bool _isConfirmingTrayParentGuard;
    private static bool _hasPresentedInitialWindow;
    private static CancellationTokenSource? _activationPipeCts;
    private static Task? _activationPipeTask;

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
        WindowsNotificationService.EnsureProcessAppUserModelIdEarly();
        RegisterGlobalExceptionHandlers();
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            _uiDispatcher = DispatcherQueue.GetForCurrentThread();
            SaveDesktopExePathHint();
            StartActivationPipeServer();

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
                else if (e.PropertyName is nameof(MainViewModel.SelectedWorkspaceGuardAttached)
                    or nameof(MainViewModel.HasWorkspaces))
                {
                    _uiDispatcher?.TryEnqueue(() =>
                        _trayMenuWindow?.UpdateWorkspaces(ViewModel.Workspaces));
                }
            };
            ViewModel.Workspaces.CollectionChanged += (_, _) =>
            {
                _uiDispatcher?.TryEnqueue(() =>
                    _trayMenuWindow?.UpdateWorkspaces(ViewModel.Workspaces));
            };

            InitializeSystemThemeListener();
            InitializeSystemTray();

            bool isStartupLaunch = IsHeadlessStartupLaunch();
            if (!isStartupLaunch)
            {
                ShowOrRestoreMainWindow(isFreshLaunch: true);
            }

            // Non-blocking startup: start/connect AegisX.Daemon and open IPC stream asynchronously.
            _ = ViewModel.InitializeBackendAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.WriteCrashLog("AppLifecycle.OnLaunched", "Fatal error during OnLaunched.", ex);
            throw;
        }
    }

    private static void StartActivationPipeServer()
    {
        if (!OperatingSystem.IsWindows() || _activationPipeCts is not null)
        {
            return;
        }

        _activationPipeCts = new CancellationTokenSource();
        var ct = _activationPipeCts.Token;
        _activationPipeTask = Task.Run(() => RunActivationPipeLoopAsync(ct), CancellationToken.None);
    }

    private static void StopActivationPipeServer()
    {
        var cts = Interlocked.Exchange(ref _activationPipeCts, null);
        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            try { cts.Dispose(); } catch { }
        }
    }

    private static async Task RunActivationPipeLoopAsync(CancellationToken ct)
    {
        string endpoint = PipeEndpointHelper.ResolveEndpoint(Program.ActivationPipeBaseName, scopeByUserSid: true);
        string pipeName = PipeEndpointHelper.ExtractPipeName(endpoint);

        while (!ct.IsCancellationRequested && !_isShuttingDown)
        {
            NamedPipeServerStream? server = null;
            try
            {
                var pipeSecurity = new PipeSecurity();
                var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
                pipeSecurity.AddAccessRule(new PipeAccessRule(networkSid, PipeAccessRights.FullControl, AccessControlType.Deny));
                var userSid = WindowsIdentity.GetCurrent().User;
                if (userSid is not null)
                {
                    pipeSecurity.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow));
                }

                server = NamedPipeServerStreamAcl.Create(
                    pipeName,
                    PipeDirection.In,
                    maxNumberOfServerInstances: 4,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 0,
                    outBufferSize: 0,
                    pipeSecurity);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                string? line = await ReadBoundedActivationLineAsync(server, maxBytes: 64 * 1024, ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(line) && !_isShuttingDown)
                {
                    using var doc = JsonDocument.Parse(line);
                    string command = doc.RootElement.TryGetProperty("command", out var cmdProp)
                        ? cmdProp.GetString() ?? string.Empty
                        : string.Empty;
                    string argsText = doc.RootElement.TryGetProperty("args", out var argsProp)
                        ? argsProp.GetString() ?? string.Empty
                        : string.Empty;

                    if (string.Equals(command, "toast-activate", StringComparison.OrdinalIgnoreCase))
                    {
                        _uiDispatcher?.TryEnqueue(() => NotificationService?.HandleExternalActivationArgs(argsText));
                    }
                    else if (string.Equals(command, "show-window", StringComparison.OrdinalIgnoreCase))
                    {
                        _uiDispatcher?.TryEnqueue(() => ShowOrRestoreMainWindow());
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("AppLifecycle", "Activation pipe listener encountered a transient error.", ex);
                try { await Task.Delay(150, ct).ConfigureAwait(false); } catch { break; }
            }
            finally
            {
                if (server is not null)
                {
                    try { await server.DisposeAsync().ConfigureAwait(false); } catch { }
                }
            }
        }
    }

    private static async Task<string?> ReadBoundedActivationLineAsync(PipeStream stream, int maxBytes, CancellationToken ct)
    {
        byte[] chunk = System.Buffers.ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            using var ms = new MemoryStream(capacity: 512);
            while (true)
            {
                int read = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                int newlineIndex = Array.IndexOf(chunk, (byte)'\n', 0, read);
                int toCopy = newlineIndex >= 0 ? newlineIndex : read;
                if (ms.Length + toCopy > maxBytes)
                {
                    AegisClientLogger.Warn("AppLifecycle", $"Dropped oversized activation pipe payload exceeding {maxBytes} bytes.");
                    return null;
                }

                if (toCopy > 0)
                {
                    ms.Write(chunk, 0, toCopy);
                }

                if (newlineIndex >= 0)
                {
                    break;
                }
            }

            if (ms.Length == 0)
            {
                return null;
            }

            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length).TrimEnd('\r').TrimStart('\uFEFF');
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(chunk);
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
            onContextMenuRequested: anchor =>
            {
                if (_uiDispatcher is not null)
                {
                    _uiDispatcher.TryEnqueue(() => ShowTrayContextMenu(anchor));
                }
                else
                {
                    ShowTrayContextMenu(anchor);
                }
            });
        _trayIconService.Initialize("AegisX — Developer Security Console");
    }

    private static TrayMenuWindow CreateAndPrewarmTrayMenuWindow()
    {
        var window = new TrayMenuWindow(
            onOpenApp: () => ShowOrRestoreMainWindow(),
            onOpenSettings: () => ShowOrRestoreMainWindow(NavSection.Settings),
            onAddProject: () => ShowOrRestoreMainWindow(NavSection.ProjectsRules, openAddProjectDialog: true),
            onToggleWorkspaceGuard: async (workspace, enabled) =>
            {
                if (!enabled)
                {
                    var ancestors = ViewModel.GetActiveGuardingAncestors(workspace);
                    if (ancestors.Count > 0)
                    {
                        if (_isConfirmingTrayParentGuard)
                        {
                            return;
                        }

                        _isConfirmingTrayParentGuard = true;
                        try
                        {
                            _trayMenuWindow?.HideMenu();
                            bool confirmed = await TrayParentGuardPopupWindow.ShowConfirmAsync(
                                workspace,
                                ancestors,
                                ViewModel.AppTheme,
                                popup => _activeTrayParentGuardPopup = popup).ConfigureAwait(true);
                            if (!confirmed)
                            {
                                return;
                            }

                            var (confirmOk, confirmErr) = await ViewModel.SetWorkspaceGuardAttachedAsync(
                                workspace,
                                attached: false,
                                disableGuardingAncestors: true).ConfigureAwait(true);
                            if (!confirmOk && !string.IsNullOrWhiteSpace(confirmErr))
                            {
                                ViewModel.ReportNonFatalError(confirmErr);
                            }
                        }
                        finally
                        {
                            _isConfirmingTrayParentGuard = false;
                        }
                        return;
                    }
                }

                var (ok, err) = await ViewModel.ToggleWorkspaceGuardAsync(workspace, enabled).ConfigureAwait(true);
                if (!ok && !string.IsNullOrWhiteSpace(err))
                {
                    ViewModel.ReportNonFatalError(err);
                }
            },
            onSetCliMode: async mode =>
            {
                var (ok, err) = await ViewModel.SetCliExecutionModeAsync(mode).ConfigureAwait(true);
                if (!ok && !string.IsNullOrWhiteSpace(err))
                {
                    ViewModel.ReportNonFatalError(err);
                }
            },
            onExitApp: ShutdownApplicationAsync);

        window.Prewarm(ViewModel.AppTheme, ViewModel.PipeConnected, ViewModel.CliExecutionMode, ViewModel.Workspaces);
        _trayMenuWindow = window;
        return window;
    }

    private static void ShowTrayContextMenu(TrayMenuAnchor anchor)
    {
        if (_isShuttingDown || ViewModel is null)
        {
            return;
        }

        if (_uiDispatcher is not null && !_uiDispatcher.HasThreadAccess)
        {
            _uiDispatcher.TryEnqueue(() => ShowTrayContextMenu(anchor));
            return;
        }

        try
        {
            if (_trayMenuWindow is null || _trayMenuWindow.IsDisposed)
            {
                CreateAndPrewarmTrayMenuWindow();
            }

            _trayMenuWindow!.ShowNearTrayAnchor(
                anchor,
                ViewModel.AppTheme,
                ViewModel.PipeConnected,
                ViewModel.CliExecutionMode,
                ViewModel.Workspaces);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "ShowTrayContextMenu failed; attempting lazy rebuild.", ex);
            try
            {
                var rebuilt = CreateAndPrewarmTrayMenuWindow();
                rebuilt.ShowNearTrayAnchor(
                    anchor,
                    ViewModel.AppTheme,
                    ViewModel.PipeConnected,
                    ViewModel.CliExecutionMode,
                    ViewModel.Workspaces);
            }
            catch (Exception retryEx)
            {
                AegisClientLogger.Error("TrayMenu", "Retry showing WinUI 3 tray menu failed.", retryEx);
            }
        }
    }

    public static void ShowOrRestoreMainWindow(
        NavSection? navigateTo = null,
        bool openAddProjectDialog = false,
        bool isFreshLaunch = false)
    {
        if (_isShuttingDown || ViewModel is null)
        {
            return;
        }

        bool wasHiddenOrNew = MainWindowInstance is null
            || !MainWindowInstance.AppWindow.IsVisible
            || (MainWindowInstance.AppWindow.Presenter is OverlappedPresenter overlapped
                && overlapped.State == OverlappedPresenterState.Minimized);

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
        else if (openAddProjectDialog)
        {
            MainWindowInstance.NavigateTo(NavSection.ProjectsRules);
        }

        if (wasHiddenOrNew && !openAddProjectDialog)
        {
            bool effectiveFresh = isFreshLaunch && !_hasPresentedInitialWindow;
            _hasPresentedInitialWindow = true;
            MainWindowInstance.PlayLaunchIntro(effectiveFresh);
        }
        else
        {
            _hasPresentedInitialWindow = true;
        }

        MainWindowInstance.BringToForeground();

        if (openAddProjectDialog)
        {
            MainWindowInstance.RequestOpenAddProjectDialog();
        }

        _ = ViewModel.RefreshAfterTrayRestoreAsync();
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

        void HideAllVisualsSynchronously()
        {
            try
            {
                NotificationService?.ShutdownAndClearAll();
            }
            catch
            {
            }

            try
            {
                StopActivationPipeServer();
            }
            catch
            {
            }

            try
            {
                _activeTrayParentGuardPopup?.CloseFromShutdown();
                _activeTrayParentGuardPopup = null;
                _trayMenuWindow?.HideMenu();
            }
            catch
            {
            }

            try
            {
                _trayIconService?.RemoveIconImmediately();
                _trayIconService?.Dispose();
                _trayIconService = null;
            }
            catch
            {
            }

            try
            {
                MainWindowInstance?.AppWindow?.Hide();
            }
            catch
            {
            }
        }

        // Step 1: Instantly vanish tray submenu, tray menu, tray icon, and main window before any await.
        if (_uiDispatcher is null || _uiDispatcher.HasThreadAccess)
        {
            HideAllVisualsSynchronously();
        }
        else
        {
            _uiDispatcher.TryEnqueue(HideAllVisualsSynchronously);
        }

        try
        {
            PipeClient?.PrepareForShutdown();
            DaemonLifecycle?.DisableAutoRestart();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AppLifecycle", "Error preparing pipe/lifecycle for shutdown.", ex);
        }

        // Step 2: Run daemon/shutdown IPC (1500ms cap) + NTFS teardown + pipe cleanup off the UI thread.
        await Task.Run(async () =>
        {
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

            try
            {
                if (PipeClient is not null)
                {
                    await Task.WhenAny(PipeClient.DisableForShutdownAsync(), Task.Delay(350)).ConfigureAwait(false);
                    await Task.WhenAny(PipeClient.DisposeAsync().AsTask(), Task.Delay(350)).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("AppLifecycle", "Error closing pipe client during shutdown.", ex);
            }
        }).ConfigureAwait(false);

        void CompleteFinalExit()
        {
            HideAllVisualsSynchronously();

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

            Program.ReleaseSingleInstanceMutex();
            Environment.Exit(0);
        }

        if (_uiDispatcher is not null && !_uiDispatcher.HasThreadAccess)
        {
            var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (!_uiDispatcher.TryEnqueue(() =>
            {
                try { CompleteFinalExit(); }
                finally { done.TrySetResult(true); }
            }))
            {
                Program.ReleaseSingleInstanceMutex();
                Environment.Exit(0);
                return;
            }

            await Task.WhenAny(done.Task, Task.Delay(500)).ConfigureAwait(false);
            Program.ReleaseSingleInstanceMutex();
            Environment.Exit(0);
        }
        else
        {
            CompleteFinalExit();
        }
    }

    public static void ShutdownBackendSync()
    {
        if (Interlocked.Exchange(ref _shutdownInitiated, 1) != 0)
        {
            return;
        }

        _isShuttingDown = true;
        try { NotificationService?.ShutdownAndClearAll(); } catch { }
        try { StopActivationPipeServer(); } catch { }
        try { _trayIconService?.Dispose(); _trayIconService = null; } catch { }
        try { _trayMenuWindow?.DestroyForShutdown(); _trayMenuWindow = null; } catch { }
        try { ViewModel?.Shutdown(); } catch { }

        try
        {
            PipeClient?.PrepareForShutdown();
            DaemonLifecycle?.DisableAutoRestart();
            if (DaemonLifecycle is not null)
            {
                Task.Run(async () => await DaemonLifecycle.ShutdownAllSessionDaemonsAsync(PipeClient).ConfigureAwait(false))
                    .Wait(TimeSpan.FromMilliseconds(2200));
            }
        }
        catch
        {
        }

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
        AegisClientLogger.WriteCrashLog("GlobalUI.UnhandledException", $"Unhandled UI exception: {e.Message}", ex);

        bool isFatalStartupOrCorruption =
            ex is OutOfMemoryException or StackOverflowException or AccessViolationException ||
            ViewModel is null;

        if (isFatalStartupOrCorruption)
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
        AegisClientLogger.WriteCrashLog("TaskScheduler.UnobservedTaskException", "Observed unobserved background task exception.", e.Exception);
        e.SetObserved();
    }

    private static void OnDomainUnhandledException(object sender, System.UnhandledExceptionEventArgs e)
    {
        var ex = e.ExceptionObject as Exception;
        var summary = $"Unhandled AppDomain exception (IsTerminating={e.IsTerminating}, ExceptionObject={e.ExceptionObject?.GetType().FullName ?? "null"}).";
        AegisClientLogger.WriteCrashLog("AppDomain.UnhandledException", summary, ex);

        if (e.IsTerminating)
        {
            ShutdownBackendSync();
        }
    }
}
