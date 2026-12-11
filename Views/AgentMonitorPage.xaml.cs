using System;
using System.Collections.Specialized;
using System.Linq;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

using Microsoft.UI.Xaml.Navigation;
using WinRT.Interop;

namespace AegisX.Views;

public sealed partial class AgentMonitorPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;

    public AgentMonitorPage()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            ViewModel.Workspaces.CollectionChanged += OnWorkspacesChanged;
            RefreshAgentCombo();
            UpdateFilterTabStyles();
        };
        Unloaded += (_, _) =>
        {
            ViewModel.Workspaces.CollectionChanged -= OnWorkspacesChanged;
        };
        ActualThemeChanged += (_, _) => UpdateFilterTabStyles();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _ = ViewModel.RefreshDetectedAgentsAsync();
        _ = ViewModel.RefreshCliExecutionModeAsync();
    }

    private async void OnRefreshLiveAgentsClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn) btn.IsEnabled = false;
        try
        {
            await ViewModel.RefreshDetectedAgentsAsync(forceScan: true);
        }
        finally
        {
            if (sender is Button b) b.IsEnabled = true;
        }
    }

    private async void OnGuardLiveAgentClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: AgentItemViewModel liveAgent } btn) return;

        btn.IsEnabled = false;
        try
        {
            string? targetFolder = liveAgent.WorkingDirectory;
            if (string.IsNullOrWhiteSpace(targetFolder))
            {
                nint hwnd = App.MainWindowInstance is not null
                    ? WindowNative.GetWindowHandle(App.MainWindowInstance)
                    : IntPtr.Zero;
                targetFolder = RegisterFolderDialog.PickFolderWithNativeDialog(hwnd, null);
                if (string.IsNullOrWhiteSpace(targetFolder))
                {
                    return;
                }
            }

            var (ok, err) = await ViewModel.GuardLiveAgentAsync(liveAgent, targetFolder);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                ViewModel.ReportNonFatalError(err);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", "Failed attaching guardrails to detected agent.", ex);
            ViewModel.ReportNonFatalError($"Failed guarding agent: {ex.Message}");
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private void OnWorkspacesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        RefreshAgentCombo();
    }

    private void RefreshAgentCombo()
    {
        var agents = ViewModel.AllAgents.ToList();
        SimAgentCombo.ItemsSource = agents;
        if (ViewModel.SelectedAgent is not null && agents.Contains(ViewModel.SelectedAgent))
            SimAgentCombo.SelectedItem = ViewModel.SelectedAgent;
        else if (SimAgentCombo.Items.Count > 0)
            SimAgentCombo.SelectedIndex = 0;
    }

    private void OnToggleSimulatorClick(object sender, RoutedEventArgs e)
    {
        SimulatorPanel.Visibility = SimulatorPanel.Visibility == Visibility.Visible
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private async void OnDispatchCallClick(object sender, RoutedEventArgs e)
    {
        if (SimAgentCombo.SelectedItem is not AgentConfig agent) return;

        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            string tool = (SimToolCombo.SelectedItem as ComboBoxItem)?.Content as string ?? "execute_command";
            string args = SimArgsBox.Text ?? string.Empty;

            bool requiresPrompt = ViewModel.SimulateToolCall(agent.Id, tool, args);
            if (requiresPrompt)
            {
                await ShowPendingApprovalDialogAsync();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", "Failed dispatching simulated tool call.", ex);
            ViewModel.ReportNonFatalError($"Failed dispatching tool call: {ex.Message}");
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = ViewModel.HasSelectedAgent;
        }
    }

    private async void OnCliExecutionModeMenuClick(object sender, RoutedEventArgs e)
    {
        if (sender is not ToggleMenuFlyoutItem { Tag: string tag })
        {
            return;
        }

        var mode = tag switch
        {
            "AskUser" => CliExecutionMode.AskUser,
            "Block" => CliExecutionMode.Block,
            _ => CliExecutionMode.Allow
        };

        BlockAgentsButton.IsEnabled = false;
        try
        {
            var (ok, err) = await ViewModel.SetCliExecutionModeAsync(mode);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                ViewModel.ReportNonFatalError(err);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", $"Failed switching Block Agents mode to {mode}.", ex);
            ViewModel.ReportNonFatalError($"Failed switching Block Agents policy: {ex.Message}");
        }
        finally
        {
            BlockAgentsButton.IsEnabled = true;
        }
    }

    private async void OnAllowPendingCliClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string requestId } btn)
        {
            return;
        }

        btn.IsEnabled = false;
        try
        {
            var (ok, err) = await ViewModel.DecideCliApprovalAsync(requestId, allow: true);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                ViewModel.ReportNonFatalError(err);
            }
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnBlockPendingCliClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string requestId } btn)
        {
            return;
        }

        btn.IsEnabled = false;
        try
        {
            var (ok, err) = await ViewModel.DecideCliApprovalAsync(requestId, allow: false);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                ViewModel.ReportNonFatalError(err);
            }
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnOpenPendingApprovalClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await ShowPendingApprovalDialogAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", "Failed opening pending approval dialog.", ex);
            ViewModel.ReportNonFatalError($"Unable to open approval prompt: {ex.Message}");
        }
    }

    private async System.Threading.Tasks.Task ShowPendingApprovalDialogAsync()
    {
        await ApprovalDialog.ShowAndResolveAsync(ViewModel, XamlRoot);
    }

    private async void OnKillAgentClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ActiveProxy proxy } btn) return;

        btn.IsEnabled = false;
        try
        {
            await ViewModel.KillAgentAsync(proxy);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", "Failed killing agent proxy.", ex);
            ViewModel.ReportNonFatalError($"Failed killing agent proxy: {ex.Message}");
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnRestartProxiesClick(object sender, RoutedEventArgs e)
    {
        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            await ViewModel.RestartProxiesAsync();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", "Failed restarting proxies.", ex);
            ViewModel.ReportNonFatalError($"Failed restarting proxies: {ex.Message}");
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = true;
        }
    }

    private void OnAgentArchetypeFilterClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag }) return;
        ViewModel.SelectedAgentArchetypeFilter = tag;
        UpdateFilterTabStyles();
    }

    private void OnFilterClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag }) return;
        ViewModel.TelemetryFilter = tag switch
        {
            "Allowed" => TelemetryFilter.Allowed,
            "Approved" => TelemetryFilter.Approved,
            "Blocked" => TelemetryFilter.Blocked,
            _ => TelemetryFilter.All
        };
        UpdateFilterTabStyles();
    }

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        ViewModel.SearchQuery = SearchBox.Text ?? string.Empty;
    }

    private void UpdateFilterTabStyles()
    {
        var activeBg = App.GetThemeBrush("SurfaceContainerHighBrush");
        var activeBorder = App.GetThemeBrush("AegisBorderBrush");
        var transparent = new SolidColorBrush(Colors.Transparent);
        var onSurface = App.GetThemeBrush("AegisTextBrush");
        var variant = App.GetThemeBrush("OnSurfaceVariantBrush");

        void Apply(Button btn, bool active)
        {
            btn.Background = active ? activeBg : transparent;
            btn.BorderBrush = active ? activeBorder : transparent;
            btn.BorderThickness = new Thickness(1);
            btn.Foreground = active ? onSurface : variant;
        }

        Apply(ArchetypeAllBtn, string.Equals(ViewModel.SelectedAgentArchetypeFilter, "All", StringComparison.OrdinalIgnoreCase));
        Apply(ArchetypeIdeBtn, string.Equals(ViewModel.SelectedAgentArchetypeFilter, "Agentic IDE", StringComparison.OrdinalIgnoreCase));
        Apply(ArchetypeAppBtn, string.Equals(ViewModel.SelectedAgentArchetypeFilter, "Agentic App", StringComparison.OrdinalIgnoreCase));
        Apply(ArchetypeCliBtn, string.Equals(ViewModel.SelectedAgentArchetypeFilter, "Agentic CLI", StringComparison.OrdinalIgnoreCase));

        Apply(FilterAllBtn, ViewModel.TelemetryFilter == TelemetryFilter.All);
        Apply(FilterAllowedBtn, ViewModel.TelemetryFilter == TelemetryFilter.Allowed);
        Apply(FilterApprovedBtn, ViewModel.TelemetryFilter == TelemetryFilter.Approved);
        Apply(FilterBlockedBtn, ViewModel.TelemetryFilter == TelemetryFilter.Blocked);
    }
}
