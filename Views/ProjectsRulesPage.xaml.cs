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
    private bool _isSyncingAttachGuardToggle;
    private bool _isRegisterDialogOpen;
    private bool _areVmHandlersAttached;
    private string? _lastSubPageAnimationKey;
    private Storyboard? _activeTransitionStoryboard;
    private string? _editingPathPattern;
    private string? _editingRegexPattern;

    public ProjectsRulesPage()
    {
        InitializeComponent();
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
            UpdateSafePresetVisual();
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

    private void SyncGuardTogglesUi()
    {
        _isSyncingAgentUi = true;
        _isSyncingAttachGuardToggle = true;
        try
        {
            if (WorkspaceAttachGuardToggle is not null)
            {
                bool desired = ViewModel.SelectedWorkspaceGuardAttached;
                if (WorkspaceAttachGuardToggle.IsOn != desired)
                {
                    WorkspaceAttachGuardToggle.IsOn = desired;
                }
            }

            if (AttachGuardToggle is not null)
            {
                bool desiredAgent = ViewModel.SelectedAgent?.GuardAttached ?? false;
                if (AttachGuardToggle.IsOn != desiredAgent)
                {
                    AttachGuardToggle.IsOn = desiredAgent;
                }
            }

            if (OverrideBasicRulesToggle is not null)
            {
                bool desiredOverride = ViewModel.SelectedAgentOverrideBasicRules;
                if (OverrideBasicRulesToggle.IsOn != desiredOverride)
                {
                    OverrideBasicRulesToggle.IsOn = desiredOverride;
                }
            }

            UpdateSafePresetVisual();
        }
        finally
        {
            _isSyncingAttachGuardToggle = false;
            _isSyncingAgentUi = false;
        }
    }

    private void UpdateSafePresetVisual()
    {
        if (SafePresetBtn is null)
        {
            return;
        }

        bool isActive = ViewModel.IsSafePresetActiveForSelectedAgent;
        SafePresetBtn.Background = App.GetThemeBrush(isActive ? "AllowedContainerBrush" : "SurfaceContainerBrush");
        SafePresetBtn.BorderBrush = App.GetThemeBrush(isActive ? "AllowedBrush" : "OutlineBrush");
        SafePresetBtn.Foreground = App.GetThemeBrush(isActive ? "OnAllowedContainerBrush" : "AegisTextBrush");
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.SelectedWorkspaceGuardAttached)
            or nameof(MainViewModel.SelectedAgentOverrideBasicRules)
            or nameof(MainViewModel.IsSafePresetActiveForSelectedAgent))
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
        if (_isSyncingAttachGuardToggle || _isSyncingAgentUi || ViewModel.SelectedWorkspace is null)
        {
            return;
        }

        if (sender is not ToggleSwitch toggle)
        {
            return;
        }

        var ws = ViewModel.SelectedWorkspace;
        bool nextState = toggle.IsOn;

        if (!nextState)
        {
            var ancestors = ViewModel.GetActiveGuardingAncestors(ws);
            if (ancestors.Count > 0)
            {
                // Snap back to ON immediately (zero flicker, no IPC sent yet) while confirming.
                _isSyncingAttachGuardToggle = true;
                try
                {
                    toggle.IsOn = true;
                }
                finally
                {
                    _isSyncingAttachGuardToggle = false;
                }

                var parentChain = string.Join(" -> ", ancestors.Select(a => a.Name));
                var dialog = new ContentDialog
                {
                    Title = "Parent Folder Guard Is Active",
                    Content = $"Attach Guard is active on '{ws.Name}' because parent folder(s) '{parentChain}' have Attach Guard turned ON. Turn OFF Attach Guard on the parent folder(s) as well?",
                    PrimaryButtonText = "Turn Off Parent Guard",
                    CloseButtonText = "Cancel",
                    DefaultButton = ContentDialogButton.Close,
                    XamlRoot = XamlRoot,
                    RequestedTheme = App.EffectiveTheme
                };

                var result = await dialog.ShowAsync();
                if (result != ContentDialogResult.Primary)
                {
                    return;
                }

                try
                {
                    var (ok, _) = await ViewModel.SetWorkspaceGuardAttachedAsync(
                        ws,
                        attached: false,
                        disableGuardingAncestors: true);
                    if (!ok)
                    {
                        SyncGuardTogglesUi();
                    }
                }
                catch (Exception ex)
                {
                    AegisClientLogger.Warn("ProjectsRulesPage", "Failed disabling guarding parent Attach Guard.", ex);
                    SyncGuardTogglesUi();
                    ViewModel.ReportNonFatalError($"Failed toggling Attach Guard: {ex.Message}");
                }

                return;
            }

            if (!ws.IsGuardAttached)
            {
                return;
            }

            try
            {
                var (ok, _) = await ViewModel.SetWorkspaceGuardAttachedAsync(
                    ws,
                    attached: false,
                    disableGuardingAncestors: false);
                if (!ok)
                {
                    SyncGuardTogglesUi();
                }
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("ProjectsRulesPage", "Failed toggling workspace Attach Guard OFF.", ex);
                SyncGuardTogglesUi();
                ViewModel.ReportNonFatalError($"Failed toggling Attach Guard: {ex.Message}");
            }

            return;
        }

        if (ws.IsGuardAttached)
        {
            return;
        }

        try
        {
            var (ok, _) = await ViewModel.SetWorkspaceGuardAttachedAsync(
                ws,
                attached: true,
                disableGuardingAncestors: false);
            if (!ok)
            {
                SyncGuardTogglesUi();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed toggling workspace Attach Guard ON.", ex);
            SyncGuardTogglesUi();
            ViewModel.ReportNonFatalError($"Failed toggling Attach Guard: {ex.Message}");
        }
    }

    private void OnBasicRuleAllowClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm }) return;
        _ = ViewModel.SetBasicRuleDecisionAsync(perm, PolicyRuleDecision.Allow);
    }

    private void OnBasicRuleBlockClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm }) return;
        _ = ViewModel.SetBasicRuleDecisionAsync(perm, PolicyRuleDecision.Block);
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
        if (_isSyncingAgentUi || ViewModel.SelectedAgent is null) return;
        if (sender is not ToggleSwitch toggle || ViewModel.SelectedAgent.GuardAttached == toggle.IsOn)
        {
            return;
        }

        bool nextState = toggle.IsOn;
        try
        {
            var (ok, _) = await ViewModel.SetSelectedAgentGuardAttachedAsync(nextState);
            if (!ok)
            {
                SyncGuardTogglesUi();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed toggling agent guard.", ex);
            SyncGuardTogglesUi();
            ViewModel.ReportNonFatalError($"Failed toggling agent guard: {ex.Message}");
        }
    }

    private async void OnOverrideBasicRulesToggled(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAgentUi || ViewModel.SelectedAgent is null) return;
        if (sender is not ToggleSwitch toggle || ViewModel.SelectedAgent.OverrideBasicRules == toggle.IsOn)
        {
            return;
        }

        bool nextState = toggle.IsOn;
        try
        {
            var (ok, _) = await ViewModel.SetSelectedAgentOverrideBasicRulesAsync(nextState);
            if (!ok)
            {
                SyncGuardTogglesUi();
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ProjectsRulesPage", "Failed toggling basic rules override.", ex);
            SyncGuardTogglesUi();
            ViewModel.ReportNonFatalError($"Failed toggling project Basic Rules override: {ex.Message}");
        }
    }

    private void OnResetAgentBasicRulesClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedAgent is null) return;
        _ = ViewModel.ResetSelectedAgentBasicRulesToProjectAsync();
    }

    private void OnApplySafePresetClick(object sender, RoutedEventArgs e)
    {
        if (ViewModel.SelectedAgent is null) return;
        _ = ViewModel.ApplySafePresetToSelectedAgentAsync();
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

    private void OnPolicyAllowClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm }) return;
        _ = ViewModel.SetToolPermissionDecisionAsync(perm, PolicyRuleDecision.Allow);
    }

    private void OnPolicyBlockClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ToolPermission perm }) return;
        _ = ViewModel.SetToolPermissionDecisionAsync(perm, PolicyRuleDecision.Block);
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
        bool timedOut = false;
        bool invalidPattern = false;
        var timeout = TimeSpan.FromMilliseconds(150);

        foreach (var pattern in ViewModel.SelectedAgent.ShellRegexPatterns)
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            try
            {
                if (IsRegexMatchSafe(candidate, pattern, timeout))
                {
                    matched = true;
                    break;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                timedOut = true;
                break;
            }
            catch (ArgumentException)
            {
                invalidPattern = true;
            }
        }

        bool isDangerBadge = matched || timedOut || invalidPattern;
        RegexTestResultBadge.Background = App.GetThemeBrush(isDangerBadge ? "BlockedContainerBrush" : "AllowedContainerBrush");
        RegexTestResultBadge.BorderBrush = App.GetThemeBrush(isDangerBadge ? "BlockedBorderBrush" : "AegisBorderBrush");
        RegexTestResultText.Foreground = App.GetThemeBrush(isDangerBadge ? "OnBlockedContainerBrush" : "OnAllowedContainerBrush");
        RegexTestResultText.Text = matched
            ? "MATCHED (AUTO-BLOCK)"
            : timedOut
                ? "REGEX TIMEOUT"
                : invalidPattern
                    ? "INVALID REGEX"
                    : "NO BLOCK MATCH";
    }

    private static bool IsRegexMatchSafe(string input, string pattern, TimeSpan timeout)
    {
        try
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, timeout);
        }
        catch (NotSupportedException)
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase, timeout);
        }
        catch (ArgumentException ex) when (ex.Message.Contains("NonBacktracking", StringComparison.OrdinalIgnoreCase))
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase, timeout);
        }
    }
}
