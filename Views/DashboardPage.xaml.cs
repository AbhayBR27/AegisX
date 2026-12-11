using System;
using System.Linq;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisX.Views;

public sealed partial class DashboardPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;
    private bool _isRegisterDialogOpen;
    private bool _isSyncingToggle;

    public DashboardPage()
    {
        InitializeComponent();
    }

    private async void OnWorkspaceGuardToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingToggle || sender is not ToggleSwitch { Tag: ProjectWorkspace workspace } toggle)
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
            if (!ok)
            {
                _isSyncingToggle = true;
                try
                {
                    toggle.IsOn = workspace.GuardEnabled;
                }
                finally
                {
                    _isSyncingToggle = false;
                }

                if (!string.IsNullOrWhiteSpace(error))
                {
                    ViewModel.ReportNonFatalError(error);
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("DashboardPage", "Failed toggling workspace guard.", ex);
            _isSyncingToggle = true;
            try
            {
                toggle.IsOn = workspace.GuardEnabled;
            }
            finally
            {
                _isSyncingToggle = false;
            }
            ViewModel.ReportNonFatalError($"Failed toggling workspace guard: {ex.Message}");
        }
        finally
        {
            toggle.IsEnabled = true;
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
