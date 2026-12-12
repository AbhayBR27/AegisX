using System;
using System.ComponentModel;
using AegisX.Daemon.Contracts;
using AegisX.ViewModels;
using CommunityToolkit.WinUI.Controls;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Windows.System;

namespace AegisX.Views;

public sealed partial class SettingsPage : Page
{
    private bool _subscribedToViewModel;
    private bool _isSyncingStartupToggle;
    private bool _isSyncingTransparencyToggle;
    private bool _isSyncingCliMode;

    public MainViewModel ViewModel => App.ViewModel;

    public SettingsPage()
    {
        InitializeComponent();
        Loaded += OnPageLoaded;
        Unloaded += OnPageUnloaded;
        ActualThemeChanged += OnPageActualThemeChanged;
        SizeChanged += OnPageSizeChanged;
    }

    private void OnPageSizeChanged(object sender, SizeChangedEventArgs e)
    {
        ApplyResponsiveLayout(e.NewSize.Width);
    }

    private void ApplyResponsiveLayout(double width)
    {
        if (width <= 0)
        {
            return;
        }

        bool isNarrow = width < 680;
        SettingsContentPanel.Padding = isNarrow
            ? new Thickness(16, 20, 16, 24)
            : new Thickness(32, 24, 32, 32);

        var alignment = isNarrow ? ContentAlignment.Vertical : ContentAlignment.Right;
        ThemeCard.ContentAlignment = alignment;
        TransparencyCard.ContentAlignment = alignment;
        StartupCard.ContentAlignment = alignment;
        CliGuardCard.ContentAlignment = alignment;
        DaemonServiceCard.ContentAlignment = alignment;
        PipeEndpointCard.ContentAlignment = alignment;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        ViewModel.RefreshStartupState();
        ApplyResponsiveLayout(ActualWidth);
        UpdateAllVisuals();
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (!_subscribedToViewModel)
        {
            ViewModel.PropertyChanged += OnViewModelPropertyChanged;
            _subscribedToViewModel = true;
        }

        ViewModel.RefreshStartupState();
        ApplyResponsiveLayout(ActualWidth);
        UpdateAllVisuals();
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        if (_subscribedToViewModel)
        {
            ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            _subscribedToViewModel = false;
        }
    }

    private void OnPageActualThemeChanged(FrameworkElement sender, object args)
    {
        UpdateAllVisuals();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.AppTheme))
        {
            DispatcherQueue?.TryEnqueue(UpdateAllVisuals);
        }
        else if (e.PropertyName is nameof(MainViewModel.IsTransparencyEnabled))
        {
            DispatcherQueue?.TryEnqueue(UpdateTransparencyVisuals);
        }
        else if (e.PropertyName is nameof(MainViewModel.RunOnWindowsStartup))
        {
            DispatcherQueue?.TryEnqueue(UpdateStartupVisuals);
        }
        else if (e.PropertyName is nameof(MainViewModel.CliExecutionMode))
        {
            DispatcherQueue?.TryEnqueue(UpdateCliGuardVisuals);
        }
        else if (e.PropertyName is nameof(MainViewModel.PipeConnected)
            or nameof(MainViewModel.PipeEnabled)
            or nameof(MainViewModel.PipeStatusText)
            or nameof(MainViewModel.HasError))
        {
            DispatcherQueue?.TryEnqueue(UpdatePipeVisuals);
        }
    }

    private void UpdateAllVisuals()
    {
        UpdateThemeVisuals();
        UpdateTransparencyVisuals();
        UpdateStartupVisuals();
        UpdateCliGuardVisuals();
        UpdatePipeVisuals();
    }

    private async void OnReconnectPipeClick(object sender, RoutedEventArgs e) =>
        await ReconnectPipeAsync();

    private async void OnPipeEndpointKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter)
        {
            return;
        }

        e.Handled = true;
        await ReconnectPipeAsync();
    }

    private async System.Threading.Tasks.Task ReconnectPipeAsync()
    {
        ReconnectPipeBtn.IsEnabled = false;
        try
        {
            await ViewModel.ReconnectBackendAsync();
            UpdatePipeVisuals();
        }
        catch (Exception ex)
        {
            ViewModel.ReportNonFatalError($"Reconnect failed: {ex.Message}");
        }
        finally
        {
            ReconnectPipeBtn.IsEnabled = true;
        }
    }

    private void OnThemeClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string mode })
        {
            return;
        }

        var target = mode switch
        {
            "Dark" => ElementTheme.Dark,
            "Default" => ElementTheme.Default,
            _ => ElementTheme.Light
        };

        App.MainWindowInstance?.ApplyTheme(target);
        UpdateAllVisuals();

        // ActualTheme settles asynchronously when switching to ElementTheme.Default.
        DispatcherQueue?.TryEnqueue(UpdateAllVisuals);
    }

    private void OnTransparencyToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingTransparencyToggle)
        {
            return;
        }

        bool enabled = TransparencyToggle.IsOn;
        if (enabled == ViewModel.IsTransparencyEnabled)
        {
            return;
        }

        ViewModel.SetTransparencyEnabled(enabled);
        UpdateTransparencyVisuals();
    }

    private void OnWindowsStartupToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingStartupToggle)
        {
            return;
        }

        bool desired = WindowsStartupToggle.IsOn;
        if (desired == ViewModel.RunOnWindowsStartup)
        {
            return;
        }

        _ = ViewModel.SetWindowsStartupEnabled(desired);
        UpdateStartupVisuals();
    }

    private async void OnCliGuardModeSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isSyncingCliMode || CliGuardModeCombo.SelectedItem is not ComboBoxItem { Tag: string tag })
        {
            return;
        }

        if (!Enum.TryParse<CliExecutionMode>(tag, ignoreCase: true, out var targetMode) ||
            targetMode == ViewModel.CliExecutionMode)
        {
            return;
        }

        CliGuardModeCombo.IsEnabled = false;
        try
        {
            var (ok, err) = await ViewModel.SetCliExecutionModeAsync(targetMode);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                ViewModel.ReportNonFatalError(err);
            }
        }
        finally
        {
            CliGuardModeCombo.IsEnabled = true;
            UpdateCliGuardVisuals();
        }
    }

    private void UpdateThemeVisuals()
    {
        var activeStyle = Resources["SegmentedThemeActiveStyle"] as Style;
        var inactiveStyle = Resources["SegmentedThemeInactiveStyle"] as Style;

        void ApplyButtonState(Button btn, ElementTheme expected)
        {
            bool isActive = ViewModel.AppTheme == expected;
            btn.Style = isActive ? activeStyle : inactiveStyle;
        }

        ApplyButtonState(ThemeLightBtn, ElementTheme.Light);
        ApplyButtonState(ThemeDarkBtn, ElementTheme.Dark);
        ApplyButtonState(ThemeDefaultBtn, ElementTheme.Default);

        var resolved = App.EffectiveTheme == ElementTheme.Dark ? "Dark" : "Light";
        ActiveThemeSummaryText.Text = ViewModel.AppTheme == ElementTheme.Default
            ? $"System ({resolved})"
            : resolved;
    }

    private void UpdateTransparencyVisuals()
    {
        bool enabled = ViewModel.IsTransparencyEnabled;
        _isSyncingTransparencyToggle = true;
        try
        {
            if (TransparencyToggle.IsOn != enabled)
            {
                TransparencyToggle.IsOn = enabled;
            }
        }
        finally
        {
            _isSyncingTransparencyToggle = false;
        }
    }

    private void UpdateStartupVisuals()
    {
        bool enabled = ViewModel.RunOnWindowsStartup;
        _isSyncingStartupToggle = true;
        try
        {
            if (WindowsStartupToggle.IsOn != enabled)
            {
                WindowsStartupToggle.IsOn = enabled;
            }
        }
        finally
        {
            _isSyncingStartupToggle = false;
        }

        StartupStatusBadgeText.Text = enabled ? "ENABLED" : "DISABLED";
        StartupStatusBadge.Background = App.GetThemeBrush(enabled ? "AllowedContainerBrush" : "SurfaceContainerLowBrush");
        StartupStatusBadge.BorderBrush = App.GetThemeBrush(enabled ? "OutlineVariantBrush" : "AegisBorderBrush");
        StartupStatusBadgeText.Foreground = App.GetThemeBrush(enabled ? "OnAllowedContainerBrush" : "OnSurfaceVariantBrush");
    }

    private void UpdateCliGuardVisuals()
    {
        string expectedTag = ViewModel.CliExecutionMode.ToString();
        _isSyncingCliMode = true;
        try
        {
            foreach (var item in CliGuardModeCombo.Items)
            {
                if (item is ComboBoxItem cbi && string.Equals(cbi.Tag as string, expectedTag, StringComparison.OrdinalIgnoreCase))
                {
                    if (!ReferenceEquals(CliGuardModeCombo.SelectedItem, cbi))
                    {
                        CliGuardModeCombo.SelectedItem = cbi;
                    }
                    break;
                }
            }
        }
        finally
        {
            _isSyncingCliMode = false;
        }
    }

    private void UpdatePipeVisuals()
    {
        bool connected = ViewModel.PipeConnected;
        bool enabled = ViewModel.PipeEnabled;
        bool isConnecting = enabled && !connected && !ViewModel.HasError;

        string badgeLabel;
        string bgKey;
        string borderKey;
        string dotKey;
        string fgKey;

        if (connected)
        {
            badgeLabel = "CONNECTED";
            bgKey = "AllowedContainerBrush";
            borderKey = "OutlineVariantBrush";
            dotKey = "AllowedBrush";
            fgKey = "OnAllowedContainerBrush";
        }
        else if (isConnecting)
        {
            badgeLabel = "CONNECTING";
            bgKey = "AskContainerBrush";
            borderKey = "OutlineVariantBrush";
            dotKey = "AskBrush";
            fgKey = "OnAskContainerBrush";
        }
        else
        {
            badgeLabel = enabled ? "OFFLINE" : "PAUSED";
            bgKey = "BlockedContainerBrush";
            borderKey = "BlockedBorderBrush";
            dotKey = "BlockedBrush";
            fgKey = "OnBlockedContainerBrush";
        }

        PipeStatusBadgeText.Text = badgeLabel;
        PipeStatusBadge.Background = App.GetThemeBrush(bgKey);
        PipeStatusBadge.BorderBrush = App.GetThemeBrush(borderKey);
        PipeStatusDot.Fill = App.GetThemeBrush(dotKey);
        PipeStatusBadgeText.Foreground = App.GetThemeBrush(fgKey);
    }
}
