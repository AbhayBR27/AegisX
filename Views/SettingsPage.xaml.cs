using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace AegisX.Views;

public sealed partial class SettingsPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;

    public SettingsPage()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            DisplayProfileCombo.ItemsSource = PolicyEngine.DisplayProfiles;
            DisplayProfileCombo.SelectedItem = ViewModel.SelectedDisplayProfile;
            UpdateDpiVisuals();
            UpdateThemeVisuals();
        };
        ActualThemeChanged += (_, _) =>
        {
            UpdateDpiVisuals();
            UpdateThemeVisuals();
        };
    }

    private void OnDisplayProfileSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DisplayProfileCombo.SelectedItem is DisplayProfile profile)
        {
            ViewModel.SelectedDisplayProfile = profile;
            UpdateDpiVisuals();
        }
    }

    private void OnDpiScaleClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string raw } && int.TryParse(raw, out int percent))
        {
            ViewModel.DpiScalePercent = percent;
            UpdateDpiVisuals();
        }
    }

    private void OnApplyRecommendedDpiClick(object sender, RoutedEventArgs e)
    {
        ViewModel.DpiScalePercent = ViewModel.SelectedDisplayProfile.RecommendedDpi;
        UpdateDpiVisuals();
    }

    private async void OnReconnectPipeClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn) btn.IsEnabled = false;
        try
        {
            await ViewModel.ReconnectBackendAsync();
        }
        catch (System.Exception ex)
        {
            ViewModel.ReportNonFatalError($"Reconnect failed: {ex.Message}");
        }
        finally
        {
            if (sender is Button b) b.IsEnabled = true;
        }
    }

    private void OnThemeClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string mode }) return;

        var target = mode switch
        {
            "Dark" => ElementTheme.Dark,
            "Default" => ElementTheme.Default,
            _ => ElementTheme.Light
        };

        App.MainWindowInstance?.ApplyTheme(target);
        UpdateThemeVisuals();
        UpdateDpiVisuals();
    }

    private void UpdateThemeVisuals()
    {
        var activeBg = App.GetThemeBrush("SurfaceContainerHighBrush");
        var activeBorder = App.GetThemeBrush("AegisBorderBrush");
        var transparent = new SolidColorBrush(Colors.Transparent);
        var textBrush = App.GetThemeBrush("AegisTextBrush");
        var variantBrush = App.GetThemeBrush("OnSurfaceVariantBrush");

        void StyleThemeBtn(Button btn, ElementTheme expected)
        {
            bool active = ViewModel.AppTheme == expected;
            btn.Background = active ? activeBg : transparent;
            btn.BorderBrush = active ? activeBorder : transparent;
            btn.BorderThickness = new Thickness(1);
            btn.Foreground = active ? textBrush : variantBrush;
        }

        StyleThemeBtn(ThemeLightBtn, ElementTheme.Light);
        StyleThemeBtn(ThemeDarkBtn, ElementTheme.Dark);
        StyleThemeBtn(ThemeDefaultBtn, ElementTheme.Default);
    }

    private void UpdateDpiVisuals()
    {
        ApplyRecommendedBtn.Content = $"Apply {ViewModel.SelectedDisplayProfile.RecommendedDpi}%";
        ApplyRecommendedBtn.Visibility = ViewModel.DpiScalePercent != ViewModel.SelectedDisplayProfile.RecommendedDpi
            ? Visibility.Visible
            : Visibility.Collapsed;

        ReadinessStatusText.Foreground = App.GetThemeBrush(
            ViewModel.Is4KOptimal ? "OnAllowedContainerBrush" : "OnAskContainerBrush");

        var activeBg = App.GetThemeBrush("SurfaceContainerHighBrush");
        var activeBorder = App.GetThemeBrush("AegisBorderBrush");
        var transparent = new SolidColorBrush(Colors.Transparent);
        var onSurface = App.GetThemeBrush("AegisTextBrush");
        var variant = App.GetThemeBrush("OnSurfaceVariantBrush");

        Button[] buttons = [Dpi100Btn, Dpi125Btn, Dpi150Btn, Dpi175Btn, Dpi200Btn, Dpi250Btn];
        foreach (var btn in buttons)
        {
            bool active = btn.Tag is string t && int.TryParse(t, out int val) && val == ViewModel.DpiScalePercent;
            btn.Background = active ? activeBg : transparent;
            btn.BorderBrush = active ? activeBorder : transparent;
            btn.BorderThickness = new Thickness(1);
            btn.Foreground = active ? onSurface : variant;
        }
    }
}
