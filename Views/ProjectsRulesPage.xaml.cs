using System;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;
using System.Text.RegularExpressions;
using AegisX.Helpers;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;

namespace AegisX.Views;

public sealed partial class ProjectsRulesPage : Page, IBackNavigationHandler
{
    public MainViewModel ViewModel => App.ViewModel;
    private RuleTab _activeTab = RuleTab.ToolPermissions;
    private bool _isSyncingAgentUi;
    private bool _isUpdatingWorkspaceGuard;
    private bool _isUpdatingAgentGuard;
    private bool _isRegisterDialogOpen;
    private bool _areVmHandlersAttached;
    private string? _lastSubPageAnimationKey;
    private Storyboard? _activeTransitionStoryboard;
    private string? _editingPathPattern;
    private string? _editingRegexPattern;

    private static readonly (string Tool, string Scope)[] PredefinedToolPresets =
    [
        ("read_file", "Read workspace files"),
        ("write_file", "Create or modify files"),
        ("delete_file", "Remove files from disk"),
        ("execute_command", "Run PowerShell or CLI process"),
        ("list_directory", "List workspace directory contents"),
        ("search_file", "Search files and text in workspace"),
        ("fetch_url", "Make external HTTP/HTTPS requests"),
        ("git_commit", "Create git commits or modify repository history"),
        ("env_read", "Access environment variables or secrets"),
        ("database_query", "Execute SQL or database queries")
    ];

    private string? _lastAutoFilledScope;

    public ProjectsRulesPage()
    {
        InitializeComponent();
        PopulateToolPresetFlyouts();
        Loaded += (_, _) =>
        {
            AttachHandlers();
            SyncGuardTogglesUi();
            UpdateTabVisuals();
            EvaluatePathTest();
            EvaluateRegexTest();
        };
        Unloaded += (_, _) => DetachHandlers();
        ActualThemeChanged += (_, _) =>
        {
            UpdateTabVisuals();
            EvaluatePathTest();
            EvaluateRegexTest();
        };
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        AttachHandlers();
        SyncGuardTogglesUi();
        UpdateTabVisuals();
        EvaluatePathTest();
        EvaluateRegexTest();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        DetachHandlers();
        base.OnNavigatedFrom(e);
    }

    private void AttachHandlers()
    {
        if (!_areVmHandlersAttached)
        {
            ViewModel.PropertyChanged += OnViewModelPropertyChanged;
            ViewModel.Workspaces.CollectionChanged += OnWorkspacesChanged;
            _areVmHandlersAttached = true;
        }

        AnimateActiveSubPageIfChanged();
    }

    private void DetachHandlers()
    {
        _lastSubPageAnimationKey = null;
        try
        {
            _activeTransitionStoryboard?.Stop();
        }
        catch
        {
        }
        if (_areVmHandlersAttached)
        {
            ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            ViewModel.Workspaces.CollectionChanged -= OnWorkspacesChanged;
            _areVmHandlersAttached = false;
        }
    }

    public bool TryGoBack()
    {
        if (ViewModel.IsAgentRulesDetail)
        {
            ViewModel.CloseAgentRulesToProjectDetail();
            return true;
        }

        if (ViewModel.IsProjectDetail)
        {
            ViewModel.CloseWorkspaceToOverview();
            return true;
        }

        return false;
    }

    private void OnWorkspacesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        EvaluatePathTest();
        EvaluateRegexTest();
    }

    private void PopulateToolPresetFlyouts()
    {
        ToolNameFlyout.Items.Clear();
        ToolScopeFlyout.Items.Clear();

        foreach (var (tool, scope) in PredefinedToolPresets)
        {
            var toolItem = new MenuFlyoutItem { Text = tool };
            toolItem.Click += (_, _) =>
            {
                NewToolNameBox.Text = tool;
                if (string.IsNullOrWhiteSpace(NewToolScopeBox.Text) ||
                    string.Equals(NewToolScopeBox.Text, _lastAutoFilledScope, StringComparison.Ordinal))
                {
                    NewToolScopeBox.Text = scope;
                    _lastAutoFilledScope = scope;
                }
            };
            ToolNameFlyout.Items.Add(toolItem);

            var scopeItem = new MenuFlyoutItem { Text = scope };
            scopeItem.Click += (_, _) =>
            {
                NewToolScopeBox.Text = scope;
                _lastAutoFilledScope = null;
            };
            ToolScopeFlyout.Items.Add(scopeItem);
        }
    }

    private void SyncGuardTogglesUi()
    {
        _isSyncingAgentUi = true;
        try
        {
            if (!_isUpdatingWorkspaceGuard && WorkspaceAttachGuardToggle is not null)
            {
                bool desired = ViewModel.SelectedWorkspaceGuardAttached;
                if (WorkspaceAttachGuardToggle.IsOn != desired)
                {
                    WorkspaceAttachGuardToggle.IsOn = desired;
                }
            }

            if (!_isUpdatingAgentGuard && AttachGuardToggle is not null)
            {
                bool desiredAgent = ViewModel.SelectedAgent?.GuardAttached ?? false;
                if (AttachGuardToggle.IsOn != desiredAgent)
                {
                    AttachGuardToggle.IsOn = desiredAgent;
                }
            }
        }
        finally
        {
            _isSyncingAgentUi = false;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.SelectedWorkspaceGuardAttached))
        {
            SyncGuardTogglesUi();
            return;
        }

        if (e.PropertyName is nameof(MainViewModel.SelectedAgent) or nameof(MainViewModel.SelectedWorkspace) or nameof(MainViewModel.IsProjectsOverview) or nameof(MainViewModel.IsProjectDetail) or nameof(MainViewModel.IsAgentRulesDetail))
        {
            SyncGuardTogglesUi();
            _isSyncingAgentUi = true;
            try
            {
                CancelPathEdit();
                CancelRegexEdit();
                EvaluatePathTest();
                EvaluateRegexTest();
                AnimateActiveSubPageIfChanged();
            }
            finally
            {
                _isSyncingAgentUi = false;
            }
        }
    }

    private void AnimateActiveSubPageIfChanged()
    {
        string key;
        UIElement targetPanel;

        if (ViewModel.IsAgentRulesDetail && ViewModel.SelectedWorkspace is not null && ViewModel.SelectedAgent is not null)
        {
            key = $"Agent:{ViewModel.SelectedWorkspace.Id}:{ViewModel.SelectedAgent.Id}";
            targetPanel = AgentRulesDetailPanel;
        }
        else if (ViewModel.IsProjectDetail && ViewModel.SelectedWorkspace is not null)
        {
            key = $"Project:{ViewModel.SelectedWorkspace.Id}";
            targetPanel = ProjectDetailPanel;
        }
        else
        {
            key = "Overview";
            targetPanel = ProjectsOverviewPanel;
        }

        if (string.Equals(_lastSubPageAnimationKey, key, StringComparison.Ordinal))
        {
            return;
        }

        _lastSubPageAnimationKey = key;
        ProjectBorderScrollViewer.ChangeView(null, 0, null, disableAnimation: true);
        PlayOpenTransitionAnimation(targetPanel);
    }

    private void PlayOpenTransitionAnimation(UIElement panel)
    {
        try
        {
            _activeTransitionStoryboard?.Stop();
        }
        catch
        {
        }

        if (panel.RenderTransform is not TranslateTransform translate)
        {
            translate = new TranslateTransform();
            panel.RenderTransform = translate;
        }

        panel.Opacity = 0;
        translate.Y = 14;

        var easing = new CubicEase { EasingMode = EasingMode.EaseOut };
        var duration = new Duration(TimeSpan.FromMilliseconds(200));

        var fade = new DoubleAnimation
        {
            From = 0,
            To = 1,
            Duration = duration,
            EasingFunction = easing
        };
        Storyboard.SetTarget(fade, panel);
        Storyboard.SetTargetProperty(fade, "Opacity");

        var slide = new DoubleAnimation
        {
            From = 14,
            To = 0,
            Duration = duration,
            EasingFunction = easing
        };
        Storyboard.SetTarget(slide, translate);
        Storyboard.SetTargetProperty(slide, "Y");

        var storyboard = new Storyboard();
        storyboard.Children.Add(fade);
        storyboard.Children.Add(slide);
        _activeTransitionStoryboard = storyboard;
        storyboard.Begin();
    }

    private void OnProjectCardClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn) return;
        var ws = btn.Tag as ProjectWorkspace ?? (btn.Tag as ProjectOverviewCardItem)?.Workspace;
        if (ws is null) return;

        ViewModel.OpenWorkspaceDetail(ws);
    }

    private void OnBackToProjectsOverviewClick(object sender, RoutedEventArgs e) =>
        ViewModel.CloseWorkspaceToOverview();

    private void OnBackToProjectDetailClick(object sender, RoutedEventArgs e) =>
        ViewModel.CloseAgentRulesToProjectDetail();

    private async void OnRegisterProjectClick(object sender, RoutedEventArgs e)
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
            if (dialog.IsRegistered && IsLoaded)
            {
                EvaluatePathTest();
                EvaluateRegexTest();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed registering project.", ex);
            ViewModel.ReportNonFatalError($"Failed opening register dialog: {ex.Message}");
        }
        finally
        {
            _isRegisterDialogOpen = false;
        }
    }

    private async void OnWorkspaceAttachGuardToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAgentUi || _isUpdatingWorkspaceGuard || ViewModel.SelectedWorkspace is null) return;
        if (sender is not ToggleSwitch toggle || ViewModel.SelectedWorkspace.IsGuardAttached == toggle.IsOn)
        {
            return;
        }

        bool previousState = ViewModel.SelectedWorkspace.IsGuardAttached;
        bool nextState = toggle.IsOn;
        _isUpdatingWorkspaceGuard = true;
        toggle.IsEnabled = false;
        try
        {
            var (ok, _) = await ViewModel.SetSelectedWorkspaceGuardAttachedAsync(nextState);
            if (!ok)
            {
                _isSyncingAgentUi = true;
                try
                {
                    toggle.IsOn = previousState;
                }
                finally
                {
                    _isSyncingAgentUi = false;
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed toggling workspace Attach Guard.", ex);
            _isSyncingAgentUi = true;
            try
            {
                toggle.IsOn = previousState;
            }
            finally
            {
                _isSyncingAgentUi = false;
            }
            ViewModel.ReportNonFatalError($"Failed toggling Attach Guard: {ex.Message}");
        }
        finally
        {
            _isUpdatingWorkspaceGuard = false;
            toggle.IsEnabled = true;
            SyncGuardTogglesUi();
        }
    }

    private async void OnBasicRuleAllowClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm } btn) return;
        btn.IsEnabled = false;
        try
        {
            await ViewModel.SetBasicRuleDecisionAsync(perm, PolicyRuleDecision.Allow);
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnBasicRuleBlockClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm } btn) return;
        btn.IsEnabled = false;
        try
        {
            await ViewModel.SetBasicRuleDecisionAsync(perm, PolicyRuleDecision.Block);
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnConfigureLiveAgentClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: AgentItemViewModel liveAgent } btn) return;
        btn.IsEnabled = false;
        try
        {
            var (ok, _) = await ViewModel.SelectOrConfigureLiveAgentAsync(liveAgent);
            if (ok)
            {
                EvaluatePathTest();
                EvaluateRegexTest();
            }
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnAttachGuardToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAgentUi || _isUpdatingAgentGuard || ViewModel.SelectedAgent is null) return;
        if (sender is not ToggleSwitch toggle || ViewModel.SelectedAgent.GuardAttached == toggle.IsOn)
        {
            return;
        }

        bool previousState = ViewModel.SelectedAgent.GuardAttached;
        bool nextState = toggle.IsOn;
        _isUpdatingAgentGuard = true;
        toggle.IsEnabled = false;
        try
        {
            var (ok, _) = await ViewModel.SetSelectedAgentGuardAttachedAsync(nextState);
            if (!ok)
            {
                _isSyncingAgentUi = true;
                try
                {
                    toggle.IsOn = previousState;
                }
                finally
                {
                    _isSyncingAgentUi = false;
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed toggling agent guard.", ex);
            _isSyncingAgentUi = true;
            try
            {
                toggle.IsOn = previousState;
            }
            finally
            {
                _isSyncingAgentUi = false;
            }
            ViewModel.ReportNonFatalError($"Failed toggling agent guard: {ex.Message}");
        }
        finally
        {
            _isUpdatingAgentGuard = false;
            toggle.IsEnabled = true;
            SyncGuardTogglesUi();
        }
    }

    private async void OnDeleteAgentClick(object sender, RoutedEventArgs e)
    {
        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            var (ok, _) = await ViewModel.TryDeleteSelectedAgentAsync();
            if (ok)
            {
                EvaluatePathTest();
                EvaluateRegexTest();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed deleting agent profile.", ex);
            ViewModel.ReportNonFatalError($"Failed deleting agent profile: {ex.Message}");
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = ViewModel.SelectedAgentCanDelete;
        }
    }

    private async void OnDeleteProjectClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedWorkspace is null) return;
        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            var (ok, _) = await ViewModel.TryDeleteWorkspaceAsync(ViewModel.SelectedWorkspace);
            if (ok)
            {
                EvaluatePathTest();
                EvaluateRegexTest();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed deleting workspace.", ex);
            ViewModel.ReportNonFatalError($"Failed deleting project: {ex.Message}");
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = true;
        }
    }

    private void OnRuleTabClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tab }) return;
        _activeTab = tab switch
        {
            "PathJail" => RuleTab.PathJail,
            "ShellRegex" => RuleTab.ShellRegex,
            _ => RuleTab.ToolPermissions
        };
        UpdateTabVisuals();
    }

    private void UpdateTabVisuals()
    {
        ToolPermissionsPanel.Visibility = _activeTab == RuleTab.ToolPermissions ? Visibility.Visible : Visibility.Collapsed;
        PathJailPanel.Visibility = _activeTab == RuleTab.PathJail ? Visibility.Visible : Visibility.Collapsed;
        ShellRegexPanel.Visibility = _activeTab == RuleTab.ShellRegex ? Visibility.Visible : Visibility.Collapsed;

        var accentBrush = App.GetThemeBrush("AegisAccentBrush");
        var transparentBrush = new SolidColorBrush(Colors.Transparent);
        var onSurface = App.GetThemeBrush("AegisTextBrush");
        var variant = App.GetThemeBrush("OnSurfaceVariantBrush");

        void StyleTab(Button btn, bool active)
        {
            btn.BorderBrush = active ? accentBrush : transparentBrush;
            btn.Foreground = active ? onSurface : variant;
        }

        StyleTab(TabToolPermissionsBtn, _activeTab == RuleTab.ToolPermissions);
        StyleTab(TabPathJailBtn, _activeTab == RuleTab.PathJail);
        StyleTab(TabShellRegexBtn, _activeTab == RuleTab.ShellRegex);
    }

    private async void OnPolicyAllowClick(object sender, RoutedEventArgs e) => await SetPolicyDecisionSafeAsync(sender, PolicyRuleDecision.Allow);

    private async void OnPolicyAskClick(object sender, RoutedEventArgs e) => await SetPolicyDecisionSafeAsync(sender, PolicyRuleDecision.Ask);

    private async void OnPolicyBlockClick(object sender, RoutedEventArgs e) => await SetPolicyDecisionSafeAsync(sender, PolicyRuleDecision.Block);

    private async System.Threading.Tasks.Task SetPolicyDecisionSafeAsync(object sender, PolicyRuleDecision decision)
    {
        if (sender is not Button { Tag: ToolPermission perm } btn) return;
        btn.IsEnabled = false;
        try
        {
            await ViewModel.SetToolPermissionDecisionAsync(perm, decision);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed updating tool permission decision.", ex);
            ViewModel.ReportNonFatalError($"Failed updating tool rule: {ex.Message}");
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnRemoveToolPermissionClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm } btn) return;
        btn.IsEnabled = false;
        try
        {
            await ViewModel.RemoveToolPermissionAsync(perm);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed removing tool permission.", ex);
            ViewModel.ReportNonFatalError($"Failed removing tool permission: {ex.Message}");
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnAddOrUpdateToolRuleClick(object sender, RoutedEventArgs e)
    {
        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            var decisionText = (NewToolDecisionCombo.SelectedItem as ComboBoxItem)?.Content as string;
            var decision = decisionText switch
            {
                "Allow" => PolicyRuleDecision.Allow,
                "Block" => PolicyRuleDecision.Block,
                _ => PolicyRuleDecision.Ask
            };

            var (ok, error) = await ViewModel.TryAddOrUpdateToolPermissionAsync(NewToolNameBox.Text, NewToolScopeBox.Text, decision);
            if (!ok)
            {
                ToolRuleErrorText.Text = error ?? "Invalid tool permission.";
                ToolRuleErrorText.Visibility = Visibility.Visible;
                return;
            }

            ToolRuleErrorText.Visibility = Visibility.Collapsed;
            NewToolNameBox.Text = string.Empty;
            NewToolScopeBox.Text = string.Empty;
            _lastAutoFilledScope = null;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed adding/updating tool rule.", ex);
            ToolRuleErrorText.Text = ex.Message;
            ToolRuleErrorText.Visibility = Visibility.Visible;
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = true;
        }
    }

    private async void OnAddPathJailClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedAgent is null) return;
        var pattern = (NewPathPatternBox.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(pattern)) return;

        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            if (_editingPathPattern is not null)
            {
                var (ok, _) = await ViewModel.UpdatePathJailPatternAsync(_editingPathPattern, pattern);
                if (ok)
                {
                    CancelPathEdit();
                    EvaluatePathTest();
                }
                return;
            }

            var (added, _) = await ViewModel.AddPathJailPatternAsync(pattern);
            if (added)
            {
                NewPathPatternBox.Text = string.Empty;
                EvaluatePathTest();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed saving path jail rule.", ex);
            ViewModel.ReportNonFatalError($"Failed saving path jail rule: {ex.Message}");
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = true;
        }
    }

    private void OnEditPathJailClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string pattern }) return;
        _editingPathPattern = pattern;
        NewPathPatternBox.Text = pattern;
        PathRuleActionBtn.Content = "Save Rule";
        CancelPathEditBtn.Visibility = Visibility.Visible;
        NewPathPatternBox.Focus(FocusState.Programmatic);
    }

    private void OnCancelPathEditClick(object sender, RoutedEventArgs e) => CancelPathEdit();

    private void CancelPathEdit()
    {
        _editingPathPattern = null;
        NewPathPatternBox.Text = string.Empty;
        PathRuleActionBtn.Content = "Add Rule";
        CancelPathEditBtn.Visibility = Visibility.Collapsed;
    }

    private async void OnRemovePathJailClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedAgent is null || sender is not Button { Tag: string pattern } btn) return;
        btn.IsEnabled = false;
        try
        {
            if (string.Equals(_editingPathPattern, pattern, StringComparison.Ordinal))
                CancelPathEdit();
            await ViewModel.RemovePathJailPatternAsync(pattern);
            EvaluatePathTest();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed removing path jail rule.", ex);
            ViewModel.ReportNonFatalError($"Failed removing path jail rule: {ex.Message}");
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private async void OnAddShellRegexClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedAgent is null) return;
        var pattern = (NewRegexPatternBox.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(pattern)) return;

        var btn = sender as Button;
        if (btn is not null) btn.IsEnabled = false;
        try
        {
            var (ok, error) = _editingRegexPattern is not null
                ? await ViewModel.TryUpdateShellRegexPatternAsync(_editingRegexPattern, pattern)
                : await ViewModel.TryAddShellRegexPatternAsync(pattern);

            if (!ok)
            {
                RegexErrorText.Text = error ?? "Invalid regular expression syntax.";
                RegexErrorText.Visibility = Visibility.Visible;
                return;
            }

            RegexErrorText.Visibility = Visibility.Collapsed;
            CancelRegexEdit();
            EvaluateRegexTest();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed saving shell regex pattern.", ex);
            RegexErrorText.Text = ex.Message;
            RegexErrorText.Visibility = Visibility.Visible;
        }
        finally
        {
            if (btn is not null) btn.IsEnabled = true;
        }
    }

    private void OnEditShellRegexClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string pattern }) return;
        _editingRegexPattern = pattern;
        NewRegexPatternBox.Text = pattern;
        RegexRuleActionBtn.Content = "Save Pattern";
        CancelRegexEditBtn.Visibility = Visibility.Visible;
        RegexErrorText.Visibility = Visibility.Collapsed;
        NewRegexPatternBox.Focus(FocusState.Programmatic);
    }

    private void OnCancelRegexEditClick(object sender, RoutedEventArgs e) => CancelRegexEdit();

    private void CancelRegexEdit()
    {
        _editingRegexPattern = null;
        NewRegexPatternBox.Text = string.Empty;
        RegexRuleActionBtn.Content = "Add Pattern";
        CancelRegexEditBtn.Visibility = Visibility.Collapsed;
        RegexErrorText.Visibility = Visibility.Collapsed;
    }

    private async void OnRemoveShellRegexClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedAgent is null || sender is not Button { Tag: string pattern } btn) return;
        btn.IsEnabled = false;
        try
        {
            if (string.Equals(_editingRegexPattern, pattern, StringComparison.Ordinal))
                CancelRegexEdit();
            await ViewModel.RemoveShellRegexPatternAsync(pattern);
            EvaluateRegexTest();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed removing shell regex pattern.", ex);
            ViewModel.ReportNonFatalError($"Failed removing shell regex pattern: {ex.Message}");
        }
        finally
        {
            btn.IsEnabled = true;
        }
    }

    private void OnPathTestTextChanged(object sender, TextChangedEventArgs e) => EvaluatePathTest();
    private void OnRegexTestTextChanged(object sender, TextChangedEventArgs e) => EvaluateRegexTest();

    private void EvaluatePathTest()
    {
        if (ViewModel.SelectedAgent is null) return;
        bool inside = PolicyEngine.IsPathAllowedByJail(
            ViewModel.SelectedAgent.WorkspacePath,
            ViewModel.SelectedAgent.PathJailPatterns,
            PathTestBox.Text ?? string.Empty);

        PathTestResultBadge.Background = App.GetThemeBrush(inside ? "AllowedContainerBrush" : "BlockedContainerBrush");
        PathTestResultBadge.BorderBrush = App.GetThemeBrush(inside ? "AegisBorderBrush" : "BlockedBorderBrush");
        PathTestResultText.Foreground = App.GetThemeBrush(inside ? "OnAllowedContainerBrush" : "OnBlockedContainerBrush");
        PathTestResultText.Text = inside ? "INSIDE JAIL (ALLOW)" : "ESCAPES JAIL (BLOCK)";
    }

    private void EvaluateRegexTest()
    {
        if (ViewModel.SelectedAgent is null) return;
        string candidate = RegexTestBox.Text ?? string.Empty;
        bool matched = false;

        foreach (var pattern in ViewModel.SelectedAgent.ShellRegexPatterns)
        {
            try
            {
                if (Regex.IsMatch(candidate, pattern, RegexOptions.IgnoreCase))
                {
                    matched = true;
                    break;
                }
            }
            catch (ArgumentException) { }
        }

        RegexTestResultBadge.Background = App.GetThemeBrush(matched ? "BlockedContainerBrush" : "AllowedContainerBrush");
        RegexTestResultBadge.BorderBrush = App.GetThemeBrush(matched ? "BlockedBorderBrush" : "AegisBorderBrush");
        RegexTestResultText.Foreground = App.GetThemeBrush(matched ? "OnBlockedContainerBrush" : "OnAllowedContainerBrush");
        RegexTestResultText.Text = matched ? "MATCHED (AUTO-BLOCK)" : "NO BLOCK MATCH";
    }
}
