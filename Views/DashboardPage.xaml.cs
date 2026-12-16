using System;
using System.ComponentModel;
using System.Linq;
using System.Numerics;
using System.Runtime.CompilerServices;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;

namespace AegisX.Views;

public sealed partial class DashboardPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;
    private readonly ConditionalWeakTable<ToggleSwitch, PropertyChangedEventHandler> _toggleSubscriptions = new();
    private bool _isRegisterDialogOpen;
    private bool _isSyncingToggle;

    public DashboardPage()
    {
        InitializeComponent();
    }

    public void PlayEntranceReveal()
    {
        AnimateCardReveal(DashboardHeaderRow, TimeSpan.FromMilliseconds(80));
        AnimateCardReveal(DashboardKpiRow, TimeSpan.FromMilliseconds(150));
        AnimateCardReveal(WorkspacesCard, TimeSpan.FromMilliseconds(220));
        AnimateCardReveal(RecentActivityCard, TimeSpan.FromMilliseconds(280));
    }

    private static void AnimateCardReveal(UIElement target, TimeSpan delay)
    {
        ElementCompositionPreview.SetIsTranslationEnabled(target, true);
        var visual = ElementCompositionPreview.GetElementVisual(target);
        var compositor = visual.Compositor;

        var easing = compositor.CreateCubicBezierEasingFunction(
            new Vector2(0.16f, 1.0f),
            new Vector2(0.30f, 1.0f));
        var duration = TimeSpan.FromMilliseconds(680);

        visual.Opacity = 0f;
        visual.Properties.InsertVector3("Translation", new Vector3(0f, 12f, 0f));

        var opacityAnim = compositor.CreateScalarKeyFrameAnimation();
        opacityAnim.InsertKeyFrame(0f, 0f);
        opacityAnim.InsertKeyFrame(1f, 1f, easing);
        opacityAnim.Duration = duration;
        opacityAnim.DelayTime = delay;

        var slideAnim = compositor.CreateScalarKeyFrameAnimation();
        slideAnim.InsertKeyFrame(0f, 12f);
        slideAnim.InsertKeyFrame(1f, 0f, easing);
        slideAnim.Duration = duration;
        slideAnim.DelayTime = delay;

        visual.StartAnimation("Opacity", opacityAnim);
        visual.StartAnimation("Translation.Y", slideAnim);
    }

    private void OnWorkspaceToggleLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is not ToggleSwitch { Tag: ProjectWorkspace workspace } toggle)
        {
            return;
        }

        if (_toggleSubscriptions.TryGetValue(toggle, out var oldHandler))
        {
            workspace.PropertyChanged -= oldHandler;
            _toggleSubscriptions.Remove(toggle);
        }

        PropertyChangedEventHandler handler = (_, args) =>
        {
            if (args.PropertyName is not (null or "" or nameof(ProjectWorkspace.GuardEnabled) or nameof(ProjectWorkspace.IsGuardAttached)))
            {
                return;
            }

            if (!toggle.IsEnabled)
            {
                return;
            }

            _isSyncingToggle = true;
            try
            {
                if (toggle.IsOn != workspace.GuardEnabled)
                {
                    toggle.IsOn = workspace.GuardEnabled;
                }
            }
            finally
            {
                _isSyncingToggle = false;
            }
        };

        workspace.PropertyChanged += handler;
        _toggleSubscriptions.AddOrUpdate(toggle, handler);

        if (toggle.IsEnabled)
        {
            _isSyncingToggle = true;
            try
            {
                if (toggle.IsOn != workspace.GuardEnabled)
                {
                    toggle.IsOn = workspace.GuardEnabled;
                }
            }
            finally
            {
                _isSyncingToggle = false;
            }
        }
    }

    private void OnWorkspaceToggleUnloaded(object sender, RoutedEventArgs e)
    {
        if (sender is ToggleSwitch toggle && _toggleSubscriptions.TryGetValue(toggle, out var handler))
        {
            if (toggle.Tag is ProjectWorkspace workspace)
            {
                workspace.PropertyChanged -= handler;
            }
            _toggleSubscriptions.Remove(toggle);
        }
    }

    private async void OnWorkspaceGuardToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingToggle || sender is not ToggleSwitch { Tag: ProjectWorkspace workspace } toggle || !toggle.IsEnabled)
        {
            return;
        }

        if (workspace.GuardEnabled == toggle.IsOn)
        {
            return;
        }

        bool targetState = toggle.IsOn;
        toggle.IsEnabled = false;
        try
        {
            var (ok, error) = await ViewModel.ToggleWorkspaceGuardAsync(workspace, targetState);
            if (!ok && !string.IsNullOrWhiteSpace(error) && !ViewModel.HasError)
            {
                ViewModel.ReportNonFatalError(error);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("DashboardPage", "Failed toggling workspace guard.", ex);
            ViewModel.ReportNonFatalError($"Failed toggling workspace guard: {ex.Message}");
        }
        finally
        {
            toggle.IsEnabled = true;
            _isSyncingToggle = true;
            try
            {
                var current = ViewModel.Workspaces.FirstOrDefault(
                    w => string.Equals(w.Id, workspace.Id, StringComparison.OrdinalIgnoreCase))
                    ?? workspace;
                if (toggle.IsOn != current.GuardEnabled)
                {
                    toggle.IsOn = current.GuardEnabled;
                }
            }
            finally
            {
                _isSyncingToggle = false;
            }
        }
    }

    private async void OnRegisterFolderClick(object sender, RoutedEventArgs e)
    {
        if (_isRegisterDialogOpen || XamlRoot is null) return;
        _isRegisterDialogOpen = true;
        try
        {
            var dialog = new RegisterFolderDialog(ViewModel)
            {
                XamlRoot = XamlRoot
            };
            await dialog.ShowAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("DashboardPage", "Error opening RegisterFolderDialog.", ex);
            ViewModel.ReportNonFatalError($"Unable to open folder registration dialog: {ex.Message}");
        }
        finally
        {
            _isRegisterDialogOpen = false;
        }
    }

    private async void OnReviewPendingPromptClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await ApprovalDialog.ShowAndResolveAsync(ViewModel, XamlRoot);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("DashboardPage", "Error reviewing pending approval prompt.", ex);
            ViewModel.ReportNonFatalError($"Unable to review pending prompt: {ex.Message}");
        }
    }

    private void OnWorkspaceClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: ProjectWorkspace workspace })
        {
            ViewModel.SelectWorkspace(workspace);
            App.MainWindowInstance?.NavigateTo(NavSection.ProjectsRules);
        }
    }

    private void OnViewAllMonitorClick(object sender, RoutedEventArgs e)
    {
        App.MainWindowInstance?.NavigateTo(NavSection.AgentMonitor);
    }

    private void OnRecentEventClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: TelemetryCall call })
        {
            var match = ViewModel.AllTelemetryCalls.FirstOrDefault(c => c.Id == call.Id);
            if (match is not null)
                ViewModel.SelectedCall = match;
        }
        App.MainWindowInstance?.NavigateTo(NavSection.AgentMonitor);
    }
}
