using AegisX.Helpers;
using AegisX.Models;
using AegisX.ViewModels;
using AegisX.Views;
using Microsoft.UI;
using Microsoft.UI.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using System;
using System.Collections.Generic;
using System.IO;
using Windows.System;
using Windows.UI;
using Windows.UI.Core;

namespace AegisX;

public sealed partial class MainWindow : Window
{
    private readonly PointerEventHandler _globalPointerPressedHandler;

    public MainViewModel ViewModel { get; }

    public MainWindow(MainViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();

        _globalPointerPressedHandler = OnGlobalPointerPressed;
        RootGrid.AddHandler(UIElement.PointerPressedEvent, _globalPointerPressedHandler, handledEventsToo: true);
        RootGrid.PreviewKeyDown += OnGlobalPreviewKeyDown;
        ContentFrame.Navigated += OnContentFrameNavigated;
        Closed += (_, _) =>
        {
            RootGrid.RemoveHandler(UIElement.PointerPressedEvent, _globalPointerPressedHandler);
            RootGrid.PreviewKeyDown -= OnGlobalPreviewKeyDown;
            ContentFrame.Navigated -= OnContentFrameNavigated;
        };

        RootGrid.RequestedTheme = ViewModel.AppTheme;
        RootGrid.ActualThemeChanged += (_, _) =>
        {
            ConfigureWindowIcon();
        ConfigureCustomTitleBar();
            UpdateNavHighlight(ViewModel.ActiveSection);
        };

        ConfigureWindowIcon();
        ConfigureCustomTitleBar();

        ContentFrame.Loaded += (_, _) =>
        {
            DpiScalingHelper.ConfigureHighDpiWindow(this, 1360, 860);
            NavigateTo(NavSection.Dashboard);
        };

        RootGrid.Loaded += (_, _) =>
        {
            if (RootGrid.XamlRoot is not null)
            {
                ViewModel.CurrentRasterizationScale = RootGrid.XamlRoot.RasterizationScale;
                RootGrid.XamlRoot.Changed += OnXamlRootChanged;
            }
        };
    }

    public void ApplyTheme(ElementTheme theme)
    {
        ViewModel.AppTheme = theme;
        RootGrid.RequestedTheme = theme;
        ConfigureWindowIcon();
        ConfigureCustomTitleBar();
        UpdateNavHighlight(ViewModel.ActiveSection);
    }

    public void NavigateTo(NavSection section)
    {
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
            if (File.Exists(iconPath))
            {
                AppWindow.SetIcon(iconPath);
            }
        }
        catch
        {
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
}
