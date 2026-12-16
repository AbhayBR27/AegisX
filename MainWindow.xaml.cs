using AegisX.Helpers;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using AegisX.Views;
using Microsoft.UI;
using Microsoft.UI.Composition;
using Microsoft.UI.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Runtime.InteropServices;
using Windows.System;
using Windows.UI;
using Windows.UI.Core;
using WinRT.Interop;

namespace AegisX;

public sealed partial class MainWindow : Window
{
    private readonly PointerEventHandler _globalPointerPressedHandler;
    private NavSection _initialNavSection = NavSection.Dashboard;
    private bool _isFrameLoaded;
    private bool _isAddProjectDialogOpen;
    private bool _pendingOpenAddProjectDialog;
    private nint _hSmallIcon;
    private nint _hLargeIcon;

    public MainViewModel ViewModel { get; }

    public MainWindow(MainViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();

        _globalPointerPressedHandler = OnGlobalPointerPressed;
        RootGrid.AddHandler(UIElement.PointerPressedEvent, _globalPointerPressedHandler, handledEventsToo: true);
        RootGrid.PreviewKeyDown += OnGlobalPreviewKeyDown;
        ContentFrame.Navigated += OnContentFrameNavigated;
        AppWindow.Closing += OnAppWindowClosing;
        Activated += OnWindowActivated;
        LaunchSplashOverlay.DissolveStarting += OnSplashDissolveStarting;
        LaunchSplashOverlay.Completed += OnSplashCompleted;
        Closed += (_, _) =>
        {
            RootGrid.RemoveHandler(UIElement.PointerPressedEvent, _globalPointerPressedHandler);
            RootGrid.PreviewKeyDown -= OnGlobalPreviewKeyDown;
            ContentFrame.Navigated -= OnContentFrameNavigated;
            AppWindow.Closing -= OnAppWindowClosing;
            Activated -= OnWindowActivated;
            LaunchSplashOverlay.DissolveStarting -= OnSplashDissolveStarting;
            LaunchSplashOverlay.Completed -= OnSplashCompleted;
            LaunchSplashOverlay.StopAndCleanup(hideOverlay: true);
            ReleaseWindowIconHandles();
        };

        RootGrid.RequestedTheme = ViewModel.AppTheme;
        RootGrid.ActualThemeChanged += (_, _) =>
        {
            ConfigureWindowIcon();
            ConfigureCustomTitleBar();
            UpdateNavHighlight(ViewModel.ActiveSection);
            if (LaunchSplashOverlay.Visibility == Visibility.Visible)
            {
                LaunchSplashOverlay.ApplyTheme(RootGrid.ActualTheme);
            }
            App.RefreshTrayMenuTheme();
        };

        ConfigureWindowIcon();
        ConfigureCustomTitleBar();

        ContentFrame.Loaded += (_, _) =>
        {
            if (_isFrameLoaded)
            {
                return;
            }

            _isFrameLoaded = true;
            DpiScalingHelper.ConfigureHighDpiWindow(this, 1360, 860);
            NavigateTo(_initialNavSection);
            TryFlushPendingAddProjectDialog();
        };

        RootGrid.Loaded += (_, _) =>
        {
            if (RootGrid.XamlRoot is not null)
            {
                ViewModel.CurrentRasterizationScale = RootGrid.XamlRoot.RasterizationScale;
                RootGrid.XamlRoot.Changed += OnXamlRootChanged;
                TryFlushPendingAddProjectDialog();
            }
        };
    }

    public void RequestOpenAddProjectDialog()
    {
        _pendingOpenAddProjectDialog = true;
        TryFlushPendingAddProjectDialog();
    }

    private void TryFlushPendingAddProjectDialog()
    {
        if (!_pendingOpenAddProjectDialog || !_isFrameLoaded || RootGrid.XamlRoot is null)
        {
            return;
        }

        _pendingOpenAddProjectDialog = false;
        DispatcherQueue?.TryEnqueue(() => _ = OpenAddProjectDialogAsync());
    }

    private async System.Threading.Tasks.Task OpenAddProjectDialogAsync()
    {
        if (_isAddProjectDialogOpen || RootGrid.XamlRoot is null)
        {
            return;
        }

        _isAddProjectDialogOpen = true;
        try
        {
            var dialog = new RegisterFolderDialog(ViewModel)
            {
                XamlRoot = RootGrid.XamlRoot
            };
            await dialog.ShowAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainWindow", "Error opening RegisterFolderDialog from tray action.", ex);
            ViewModel.ReportNonFatalError($"Unable to open folder registration dialog: {ex.Message}");
        }
        finally
        {
            _isAddProjectDialogOpen = false;
        }
    }

    public void ApplyTheme(ElementTheme theme)
    {
        ViewModel.AppTheme = theme;
        App.SaveThemePreference(theme);
        RootGrid.RequestedTheme = theme;
        if (LaunchSplashOverlay.Visibility == Visibility.Visible)
        {
            LaunchSplashOverlay.ApplyTheme(theme);
        }
        App.RefreshTrayMenuTheme();
        ConfigureWindowIcon();
        ConfigureCustomTitleBar();
        UpdateNavHighlight(ViewModel.ActiveSection);
    }

    public void PlayLaunchIntro(bool isFreshLaunch)
    {
        try
        {
            var shellVisual = ElementCompositionPreview.GetElementVisual(AppShellHost);
            shellVisual.StopAnimation("Opacity");
            shellVisual.Opacity = 0f;

            ElementTheme effectiveTheme = RootGrid.RequestedTheme == ElementTheme.Default
                ? RootGrid.ActualTheme
                : RootGrid.RequestedTheme;
            LaunchSplashOverlay.Start(isFreshLaunch, effectiveTheme);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("MainWindow", "Failed starting launch splash overlay; revealing shell immediately.", ex);
            ElementCompositionPreview.GetElementVisual(AppShellHost).Opacity = 1f;
            LaunchSplashOverlay.StopAndCleanup(hideOverlay: true);
        }
    }

    private void OnSplashDissolveStarting(object? sender, EventArgs e)
    {
        var shellVisual = ElementCompositionPreview.GetElementVisual(AppShellHost);
        var compositor = shellVisual.Compositor;
        var easing = compositor.CreateCubicBezierEasingFunction(
            new Vector2(0.16f, 1.0f),
            new Vector2(0.30f, 1.0f));

        var fadeIn = compositor.CreateScalarKeyFrameAnimation();
        fadeIn.InsertKeyFrame(0f, 0f);
        fadeIn.InsertKeyFrame(1f, 1f, easing);
        fadeIn.Duration = TimeSpan.FromMilliseconds(680);
        shellVisual.StartAnimation("Opacity", fadeIn);

        if (ContentFrame.Content is DashboardPage dashboardPage)
        {
            dashboardPage.PlayEntranceReveal();
        }
    }

    private void OnSplashCompleted(object? sender, EventArgs e)
    {
        ElementCompositionPreview.GetElementVisual(AppShellHost).Opacity = 1f;
    }

    public void BringToForeground()
    {
        try
        {
            if (AppWindow.Presenter is OverlappedPresenter overlapped &&
                overlapped.State == OverlappedPresenterState.Minimized)
            {
                overlapped.Restore();
            }

            AppWindow.Show();
            Activate();
            var hwnd = WindowNative.GetWindowHandle(this);
            if (hwnd != nint.Zero)
            {
                _ = SetForegroundWindow(hwnd);
            }
        }
        catch
        {
        }
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (!App.IsShuttingDown)
        {
            args.Cancel = true;
            LaunchSplashOverlay.StopAndCleanup(hideOverlay: true);
            ElementCompositionPreview.GetElementVisual(AppShellHost).Opacity = 1f;
            sender.Hide();
        }
    }

    private void OnWindowActivated(object sender, Microsoft.UI.Xaml.WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState != WindowActivationState.Deactivated)
        {
            ViewModel.RefreshStartupState();
        }
    }

    public void NavigateTo(NavSection section)
    {
        if (!_isFrameLoaded)
        {
            _initialNavSection = section;
            ViewModel.ActiveSection = section;
            UpdateNavHighlight(section);
            return;
        }
        Type target = section switch
        {
            NavSection.Dashboard => typeof(DashboardPage),
            NavSection.AgentMonitor => typeof(AgentMonitorPage),
            NavSection.ProjectsRules => typeof(ProjectsRulesPage),
            NavSection.Settings => typeof(SettingsPage),
            _ => typeof(DashboardPage)
        };

        if (ContentFrame.CurrentSourcePageType != target)
        {
            ContentFrame.Navigate(target);
        }
        else
        {
            ViewModel.ActiveSection = section;
            UpdateNavHighlight(section);
        }
    }

    public bool TryNavigateBack()
    {
        if (RootGrid.XamlRoot is not null && HasOpenContentDialog(RootGrid.XamlRoot))
        {
            return false;
        }

        if (ContentFrame.Content is IBackNavigationHandler pageHandler && pageHandler.TryGoBack())
        {
            return true;
        }

        if (ContentFrame.CanGoBack)
        {
            ContentFrame.GoBack();
            return true;
        }

        return false;
    }

    private void OnGlobalPointerPressed(object sender, PointerRoutedEventArgs e)
    {
        if (!e.GetCurrentPoint(RootGrid).Properties.IsXButton1Pressed)
        {
            return;
        }

        if (TryNavigateBack())
        {
            e.Handled = true;
        }
    }

    private void OnGlobalPreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.GoBack)
        {
            if (TryNavigateBack())
            {
                e.Handled = true;
            }
            return;
        }

        if (e.Key == VirtualKey.Left)
        {
            var menuState = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Menu);
            if ((menuState & CoreVirtualKeyStates.Down) == CoreVirtualKeyStates.Down &&
                TryNavigateBack())
            {
                e.Handled = true;
            }
        }
    }

    private void OnContentFrameNavigated(object sender, NavigationEventArgs e)
    {
        var section = e.SourcePageType switch
        {
            var t when t == typeof(AgentMonitorPage) => NavSection.AgentMonitor,
            var t when t == typeof(ProjectsRulesPage) => NavSection.ProjectsRules,
            var t when t == typeof(SettingsPage) => NavSection.Settings,
            _ => NavSection.Dashboard
        };

        ViewModel.ActiveSection = section;
        UpdateNavHighlight(section);
    }

    private static bool HasOpenContentDialog(XamlRoot xamlRoot)
    {
        var popups = VisualTreeHelper.GetOpenPopupsForXamlRoot(xamlRoot);
        foreach (var popup in popups)
        {
            if (popup.Child is null)
            {
                continue;
            }

            if (popup.Child is ContentDialog)
            {
                return true;
            }

            var queue = new Queue<DependencyObject>();
            queue.Enqueue(popup.Child);
            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                if (current is ContentDialog)
                {
                    return true;
                }

                int childCount = VisualTreeHelper.GetChildrenCount(current);
                for (int i = 0; i < childCount; i++)
                {
                    queue.Enqueue(VisualTreeHelper.GetChild(current, i));
                }
            }
        }

        return false;
    }

    private void ConfigureWindowIcon()
    {
        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "aegis-logo.ico");
            if (!File.Exists(iconPath))
            {
                return;
            }

            AppWindow.SetIcon(iconPath);

            var hwnd = WindowNative.GetWindowHandle(this);
            if (hwnd == nint.Zero)
            {
                return;
            }

            ReleaseWindowIconHandles();

            int cxSm = Math.Max(16, GetSystemMetrics(49 /* SM_CXSMICON */));
            int cxLg = Math.Max(32, GetSystemMetrics(11 /* SM_CXICON */));

            _hSmallIcon = LoadImageW(nint.Zero, iconPath, 1 /* IMAGE_ICON */, cxSm, cxSm, 0x0010 /* LR_LOADFROMFILE */);
            _hLargeIcon = LoadImageW(nint.Zero, iconPath, 1 /* IMAGE_ICON */, cxLg, cxLg, 0x0010 /* LR_LOADFROMFILE */);

            if (_hSmallIcon != nint.Zero)
            {
                _ = SendMessageW(hwnd, 0x0080 /* WM_SETICON */, 0 /* ICON_SMALL */, _hSmallIcon);
            }

            if (_hLargeIcon != nint.Zero)
            {
                _ = SendMessageW(hwnd, 0x0080 /* WM_SETICON */, 1 /* ICON_BIG */, _hLargeIcon);
            }
        }
        catch
        {
        }
    }

    private void ReleaseWindowIconHandles()
    {
        if (_hSmallIcon != nint.Zero)
        {
            _ = DestroyIcon(_hSmallIcon);
            _hSmallIcon = nint.Zero;
        }

        if (_hLargeIcon != nint.Zero)
        {
            _ = DestroyIcon(_hLargeIcon);
            _hLargeIcon = nint.Zero;
        }
    }

    private void ConfigureCustomTitleBar()
    {
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        if (AppWindowTitleBar.IsCustomizationSupported())
        {
            bool isDark = App.EffectiveTheme == ElementTheme.Dark;
            var surfaceColor = App.GetThemeColor(
                "AegisSurface",
                isDark ? Color.FromArgb(255, 36, 43, 37) : Color.FromArgb(255, 255, 255, 255));
            var textColor = App.GetThemeColor(
                "AegisText",
                isDark ? Color.FromArgb(255, 233, 238, 232) : Color.FromArgb(255, 40, 52, 44));
            var hoverColor = App.GetThemeColor(
                "AegisSurfaceContainerHighColor",
                isDark ? Color.FromArgb(255, 45, 54, 47) : Color.FromArgb(255, 228, 234, 224));

            var titleBar = AppWindow.TitleBar;
            titleBar.BackgroundColor = surfaceColor;
            titleBar.InactiveBackgroundColor = surfaceColor;
            titleBar.ButtonBackgroundColor = Colors.Transparent;
            titleBar.ButtonInactiveBackgroundColor = Colors.Transparent;
            titleBar.ButtonForegroundColor = textColor;
            titleBar.ButtonHoverBackgroundColor = hoverColor;
            titleBar.ButtonHoverForegroundColor = textColor;
        }
    }

    private void OnXamlRootChanged(XamlRoot sender, XamlRootChangedEventArgs args)
    {
        ViewModel.CurrentRasterizationScale = sender.RasterizationScale;
        double hairline = DpiScalingHelper.SnapHairlineToPixel(sender.RasterizationScale);
        Application.Current.Resources["SnappedHairlineThickness"] = new Thickness(hairline);
    }

    private void OnNavClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string route }) return;
        var section = route switch
        {
            "Dashboard" => NavSection.Dashboard,
            "AgentMonitor" => NavSection.AgentMonitor,
            "ProjectsRules" => NavSection.ProjectsRules,
            "Settings" => NavSection.Settings,
            _ => NavSection.Dashboard
        };
        NavigateTo(section);
    }

    private void OnErrorBannerClosed(InfoBar sender, object args)
    {
        ViewModel.ClearError();
    }

    private async void OnReconnectDaemonClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn) btn.IsEnabled = false;
        try
        {
            await ViewModel.ReconnectBackendAsync();
        }
        catch (Exception ex)
        {
            ViewModel.ReportNonFatalError($"Reconnect failed: {ex.Message}");
        }
        finally
        {
            if (sender is Button b) b.IsEnabled = true;
        }
    }

    private void UpdateNavHighlight(NavSection active)
    {
        var activeBg = App.GetThemeBrush("SurfaceContainerHighBrush");
        var activeBorder = App.GetThemeBrush("AegisBorderBrush");
        var transparentBg = new SolidColorBrush(Colors.Transparent);
        var accentBrush = App.GetThemeBrush("AegisAccentBrush");
        var textBrush = App.GetThemeBrush("AegisTextBrush");
        var variantBrush = App.GetThemeBrush("OnSurfaceVariantBrush");

        void StyleNav(Button btn, FontIcon icon, TextBlock text, bool isSelected)
        {
            btn.Background = isSelected ? activeBg : transparentBg;
            btn.BorderBrush = isSelected ? activeBorder : transparentBg;
            btn.BorderThickness = new Thickness(1);
            icon.Foreground = isSelected ? accentBrush : variantBrush;
            text.Foreground = isSelected ? textBrush : variantBrush;
        }

        StyleNav(NavDashboardBtn, NavDashboardIcon, NavDashboardText, active == NavSection.Dashboard);
        StyleNav(NavMonitorBtn, NavMonitorIcon, NavMonitorText, active == NavSection.AgentMonitor);
        StyleNav(NavProjectsBtn, NavProjectsIcon, NavProjectsText, active == NavSection.ProjectsRules);
        StyleNav(NavSettingsBtn, NavSettingsIcon, NavSettingsText, active == NavSection.Settings);
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint LoadImageW(nint hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint SendMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);
}
