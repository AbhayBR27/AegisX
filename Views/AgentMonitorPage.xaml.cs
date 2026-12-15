using System;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;
using WinRT.Interop;

namespace AegisX.Views;

public sealed partial class AgentMonitorPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;

    public AgentMonitorPage()
    {
        InitializeComponent();
        Loaded += (_, _) => UpdateFilterTabStyles();
        ActualThemeChanged += (_, _) => UpdateFilterTabStyles();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _ = ViewModel.RefreshDetectedAgentsAsync();
        _ = ViewModel.RefreshCliExecutionModeAsync();
        UpdateFilterTabStyles();
    }

    public static string FormatShortArchetype(string? archetype)
    {
        return archetype switch
        {
            "Agentic IDE" => "IDE",
            "Agentic App" => "App",
            _ => "CLI"
        };
    }

    public static string FormatAgentTooltip(int pid, string? shellProcess)
    {
        if (string.IsNullOrWhiteSpace(shellProcess))
        {
            return $"PID {pid}";
        }

        var shell = shellProcess.Trim();
        return $"PID {pid} · via {shell}";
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

    private void OnOpenAgentProjectRulesClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: AgentItemViewModel liveAgent })
        {
            return;
        }

        var workspace = ViewModel.ResolveWorkspaceForLiveAgent(liveAgent);
        if (workspace is null)
        {
            ViewModel.ReportNonFatalError($"Could not locate registered project rules for '{liveAgent.ProjectName}'.");
            return;
        }

        ViewModel.OpenWorkspaceDetail(workspace);
        App.MainWindowInstance?.NavigateTo(NavSection.ProjectsRules);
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

    private void OnAgentArchetypeFilterClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag }) return;
        ViewModel.SelectedAgentArchetypeFilter = tag;
        UpdateFilterTabStyles();
    }

    private void OnToggleActivityLogExpandedClick(object sender, RoutedEventArgs e)
    {
        ViewModel.ToggleActivityLogExpanded();
        UpdateFilterTabStyles();
    }

    private void OnToggleLatestActivityRowInspectorClick(object sender, RoutedEventArgs e)
    {
        ViewModel.ToggleActivityLogRowExpanded(ViewModel.LatestActivityLogRow);
    }

    private void OnActivityLogRowClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ActivityLogRowItem row })
        {
            return;
        }

        ViewModel.ToggleActivityLogRowExpanded(row);
    }

    private async void OnCopyTelemetryTargetClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn)
        {
            return;
        }

        string text = btn.Tag as string ?? string.Empty;
        try
        {
            var package = new DataPackage();
            package.SetText(text);
            Clipboard.SetContent(package);

            if (btn.Content is FontIcon icon)
            {
                icon.Glyph = "\uE73E";
                await Task.Delay(1200);
                icon.Glyph = "\uE8C8";
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("AgentMonitorPage", "Clipboard copy failed.", ex);
        }
    }

    private void OnFilterClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag }) return;
        ViewModel.TelemetryFilter = tag switch
        {
            "Allowed" => TelemetryFilter.Allowed,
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
        var activeBorder = App.GetThemeBrush("OutlineBrush");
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
        Apply(FilterBlockedBtn, ViewModel.TelemetryFilter == TelemetryFilter.Blocked);
    }
}
