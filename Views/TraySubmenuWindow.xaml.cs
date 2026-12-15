using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Helpers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.UI;
using Microsoft.UI.Text;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.Graphics;
using Windows.System;
using Windows.UI;
using Windows.UI.Text;

namespace AegisX.Views;

public enum TraySubmenuKind
{
    None,
    Projects,
    Policy
}

/// <summary>
/// Pre-warmed right-opening WinUI 3 companion flyout hosting the compact
/// <c>Projects</c> (144px) and <c>Agents Policy</c> (126px) tray submenus.
/// </summary>
public sealed partial class TraySubmenuWindow : Window
{
    public const int ProjectsWidthDip = 144;
    public const int PolicyWidthDip = 126;
    private const double DefaultProjectsMaxHeightDip = 120.0;
    private const double FooterAndChromeAllowanceDip = 38.0;
    private const uint WmEraseBkgnd = 0x0014;
    private const uint WmNcCalcSize = 0x0083;
    private const uint SwpNoZOrder = 0x0004;
    private const int GwlStyle = -16;
    private const nint WsThickFrame = 0x00040000;
    private const nint WsDlgFrame = 0x00400000;
    private const nint WsBorder = 0x00800000;
    private const nint WsCaption = 0x00C00000;
    private const nint WsExDlgModalFrame = 0x00000001;
    private const nint WsExWindowEdge = 0x00000100;
    private const nint WsExClientEdge = 0x00000200;
    private const int DwmwaCloak = 13;
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwcpRound = 2;
    private const int DwmwaColorNone = unchecked((int)0xFFFFFFFEu);
    private const uint SurfaceColorRefDark = 0x00252B24u;
    private const uint SurfaceColorRefLight = 0x00FFFFFFu;
    private static readonly Color OutlineColorDark = Color.FromArgb(0xFF, 0x37, 0x41, 0x38);
    private static readonly Color OutlineColorLight = Color.FromArgb(0xFF, 0xDD, 0xE3, 0xD9);
    private static readonly Color SurfaceColorDark = Color.FromArgb(0xFF, 0x24, 0x2B, 0x25);
    private static readonly Color SurfaceColorLight = Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);

    private readonly Func<ProjectWorkspace, bool, Task> _onToggleWorkspaceGuard;
    private readonly Action _onAddProject;
    private readonly Func<CliExecutionMode, Task> _onSelectCliMode;
    private readonly Action _onRequestCloseAll;
    private readonly Action? _onPointerEntered;
    private readonly Action? _onPointerExited;

    private TrayWin32Interop.WndProcDelegate? _subclassProc;
    private nint _prevWndProc;
    private nint _hwnd;

    private TraySubmenuKind _activeKind = TraySubmenuKind.None;
    private ElementTheme _currentTheme = ElementTheme.Light;
    private bool _isDarkMode;
    private bool? _lastAppliedDarkMode;
    private bool? _lastAppliedTransparency;
    private int _showGeneration;
    private EventHandler<object>? _uncloakRenderingHandler;
    private CliExecutionMode _cliMode = CliExecutionMode.Allow;
    private IReadOnlyList<ProjectWorkspace> _workspaces = Array.Empty<ProjectWorkspace>();
    private bool _disposed;

    public nint Hwnd => _hwnd;
    public bool IsDisposed => _disposed;
    public bool IsVisible => !_disposed && AppWindow?.IsVisible == true;
    public TraySubmenuKind ActiveKind => _activeKind;

    public TraySubmenuWindow(
        Func<ProjectWorkspace, bool, Task> onToggleWorkspaceGuard,
        Action onAddProject,
        Func<CliExecutionMode, Task> onSelectCliMode,
        Action onRequestCloseAll,
        Action? onPointerEntered = null,
        Action? onPointerExited = null)
    {
        _onToggleWorkspaceGuard = onToggleWorkspaceGuard ?? throw new ArgumentNullException(nameof(onToggleWorkspaceGuard));
        _onAddProject = onAddProject ?? throw new ArgumentNullException(nameof(onAddProject));
        _onSelectCliMode = onSelectCliMode ?? throw new ArgumentNullException(nameof(onSelectCliMode));
        _onRequestCloseAll = onRequestCloseAll ?? throw new ArgumentNullException(nameof(onRequestCloseAll));
        _onPointerEntered = onPointerEntered;
        _onPointerExited = onPointerExited;

        InitializeComponent();
        ConfigureChrome();
        AttachSubclassHook();
        StripNonClientStylesOnce();
        SetCloak(true);
        ApplyTheme(App.EffectiveTheme);

        AppWindow.Closing += OnAppWindowClosing;
        Activated += OnWindowActivated;
        Closed += (_, _) =>
        {
            _disposed = true;
            unchecked { _showGeneration++; }
            DetachPendingUncloak();
            AppWindow.Closing -= OnAppWindowClosing;
            Activated -= OnWindowActivated;
            UnhookSubclass();
        };
    }

    public void Prewarm(ElementTheme theme, IReadOnlyList<ProjectWorkspace> workspaces, CliExecutionMode cliMode)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            SetCloak(true);
            ApplyTheme(theme);
            UpdateProjects(workspaces);
            UpdateCliMode(cliMode);
            SetActivePanel(TraySubmenuKind.Projects);
            SubmenuRootHost.UpdateLayout();
            AppWindow.MoveAndResize(new RectInt32(-32000, -32000, ProjectsWidthDip, 160));
            AppWindow.Hide();
            _activeKind = TraySubmenuKind.None;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TraySubmenu", "TraySubmenuWindow prewarm encountered a non-fatal error.", ex);
        }
    }

    public void ApplyTheme(ElementTheme theme)
    {
        if (_disposed)
        {
            return;
        }

        bool isDark = App.IsEffectivelyDark(theme);
        bool themeOrModeChanged = _lastAppliedDarkMode != isDark || _lastAppliedTransparency != false;

        _currentTheme = theme;
        _isDarkMode = isDark;

        if (!themeOrModeChanged)
        {
            return;
        }

        SubmenuRootHost.RequestedTheme = isDark ? ElementTheme.Dark : ElementTheme.Light;

        if (SystemBackdrop is not null)
        {
            SystemBackdrop = null;
        }

        var surfaceBrush = ResolveThemeBrush(isDark, "SurfaceContainerBrush", isDark ? SurfaceColorDark : SurfaceColorLight);
        var outlineBrush = ResolveThemeBrush(isDark, "OutlineBrush", isDark ? OutlineColorDark : OutlineColorLight);
        SubmenuRootHost.Background = surfaceBrush;
        ProjectsSubmenuBorder.Background = surfaceBrush;
        ProjectsSubmenuBorder.BorderBrush = outlineBrush;
        PolicySubmenuBorder.Background = surfaceBrush;
        PolicySubmenuBorder.BorderBrush = outlineBrush;

        ApplyCrispDwmChrome(isDark, outlineBrush);
        _lastAppliedDarkMode = isDark;
        _lastAppliedTransparency = false;

        if (_activeKind == TraySubmenuKind.Projects)
        {
            RebuildProjectsRows();
        }
        else if (_activeKind == TraySubmenuKind.Policy)
        {
            UpdateCliModeVisuals();
        }
    }

    public void UpdateProjects(IReadOnlyList<ProjectWorkspace> workspaces)
    {
        _workspaces = workspaces ?? Array.Empty<ProjectWorkspace>();
        if (_disposed)
        {
            return;
        }

        RebuildProjectsRows();
    }

    public void UpdateCliMode(CliExecutionMode cliMode)
    {
        _cliMode = cliMode;
        if (_disposed)
        {
            return;
        }

        UpdateCliModeVisuals();
    }

    internal SizeInt32 PrepareAndMeasure(
        TraySubmenuKind kind,
        ElementTheme theme,
        IReadOnlyList<ProjectWorkspace> workspaces,
        CliExecutionMode cliMode,
        TrayWin32Interop.RECT workArea,
        double scale)
    {
        _workspaces = workspaces ?? Array.Empty<ProjectWorkspace>();
        _cliMode = cliMode;

        ApplyTheme(theme);
        SetActivePanel(kind);

        if (kind == TraySubmenuKind.Projects)
        {
            double maxWorkDip = Math.Max(88.0, ((workArea.Bottom - workArea.Top) / scale) - 12.0);
            ProjectsScrollViewer.MaxHeight = Math.Max(48.0, Math.Min(DefaultProjectsMaxHeightDip, maxWorkDip - FooterAndChromeAllowanceDip));
            RebuildProjectsRows();
        }
        else
        {
            UpdateCliModeVisuals();
        }

        Border activeBorder = kind == TraySubmenuKind.Projects ? ProjectsSubmenuBorder : PolicySubmenuBorder;
        double targetWidthDip = kind == TraySubmenuKind.Projects ? ProjectsWidthDip : PolicyWidthDip;

        SubmenuRootHost.UpdateLayout();
        activeBorder.Measure(new Size(targetWidthDip, double.PositiveInfinity));

        double measuredH = activeBorder.DesiredSize.Height;
        double fallbackH = kind == TraySubmenuKind.Projects ? 64.0 : 80.0;
        double logicalH = double.IsFinite(measuredH) && measuredH > 0 ? measuredH : fallbackH;

        int wPx = (int)Math.Ceiling(targetWidthDip * scale);
        int hPx = Math.Max((int)Math.Ceiling(logicalH * scale), 32);
        return new SizeInt32(wPx, hPx);
    }

    public void ShowAt(RectInt32 boundsPx)
    {
        if (_disposed)
        {
            return;
        }

        if (IsVisible)
        {
            // Already visible: update bounds in-place without cloaking/uncloaking so live toggles never blink off and back on.
            DetachPendingUncloak();
            unchecked { _showGeneration++; }
            try
            {
                if (!TrayWin32Interop.GetWindowRect(_hwnd, out var curRect) ||
                    curRect.Left != boundsPx.X ||
                    curRect.Top != boundsPx.Y ||
                    (curRect.Right - curRect.Left) != boundsPx.Width ||
                    (curRect.Bottom - curRect.Top) != boundsPx.Height)
                {
                    AppWindow.MoveAndResize(boundsPx);
                }
                SetCloak(false);
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("TraySubmenu", "Failed updating visible TraySubmenuWindow bounds.", ex);
            }
            return;
        }

        int showGen = unchecked(++_showGeneration);
        DetachPendingUncloak();

        try
        {
            SetCloak(true);
            AppWindow.MoveAndResize(boundsPx);
            AppWindow.Show(false);
            if (_hwnd != nint.Zero)
            {
                _ = TrayWin32Interop.SetWindowPos(
                    _hwnd,
                    TrayWin32Interop.HwndTopMost,
                    0, 0, 0, 0,
                    TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | TrayWin32Interop.SwpNoActivate | TrayWin32Interop.SwpShowWindow);
            }

            ScheduleAtomicUncloak(showGen);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TraySubmenu", "Failed showing TraySubmenuWindow.", ex);
        }
    }

    public void HideSubmenu()
    {
        unchecked { _showGeneration++; }
        DetachPendingUncloak();
        _activeKind = TraySubmenuKind.None;
        if (_disposed)
        {
            return;
        }

        try
        {
            SetCloak(true);
            AppWindow.Hide();
        }
        catch
        {
        }
    }

    public void DestroyForShutdown()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        HideSubmenu();
        UnhookSubclass();
        try
        {
            Close();
        }
        catch
        {
        }
    }

    private void SetActivePanel(TraySubmenuKind kind)
    {
        _activeKind = kind;
        ProjectsSubmenuBorder.Visibility = kind == TraySubmenuKind.Projects ? Visibility.Visible : Visibility.Collapsed;
        PolicySubmenuBorder.Visibility = kind == TraySubmenuKind.Policy ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RebuildProjectsRows()
    {
        ProjectsListPanel.Children.Clear();

        if (_workspaces.Count == 0)
        {
            var emptyText = new TextBlock
            {
                Text = "No projects yet",
                FontSize = 11,
                FontStyle = FontStyle.Italic,
                Foreground = App.GetThemeBrush("OnSurfaceVariantBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            var emptyRow = new Border
            {
                Height = 24,
                Padding = new Thickness(6, 0, 6, 0),
                Background = new SolidColorBrush(Colors.Transparent),
                IsHitTestVisible = true,
                Child = emptyText
            };
            ProjectsListPanel.Children.Add(emptyRow);
            return;
        }

        var compactStyle = Application.Current.Resources["CompactTrayRowStyle"] as Style;
        foreach (var workspace in _workspaces)
        {
            var grid = new Grid { ColumnSpacing = 6 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            FrameworkElement indicator = CreateProjectIndicator(workspace.IsGuardAttached);
            Grid.SetColumn(indicator, 0);

            var label = new TextBlock
            {
                Text = string.IsNullOrWhiteSpace(workspace.Name) ? workspace.Path : workspace.Name,
                FontSize = 11,
                Foreground = App.GetThemeBrush("OnSurfaceBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(label, 1);

            grid.Children.Add(indicator);
            grid.Children.Add(label);

            var btn = new Button
            {
                Tag = workspace,
                Content = grid
            };
            if (compactStyle is not null)
            {
                btn.Style = compactStyle;
            }
            ToolTipService.SetToolTip(btn, workspace.Path);
            btn.Click += OnProjectRowClick;
            ProjectsListPanel.Children.Add(btn);
        }
    }

    private static FrameworkElement CreateProjectIndicator(bool isGuarded)
    {
        if (isGuarded)
        {
            return new FontIcon
            {
                Glyph = "\uE73E",
                FontSize = 10,
                Foreground = App.GetThemeBrush("AllowedBrush"),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
        }

        return new Ellipse
        {
            Width = 6,
            Height = 6,
            Fill = new SolidColorBrush(Colors.Transparent),
            Stroke = App.GetThemeBrush("OnSurfaceVariantBrush"),
            StrokeThickness = 1,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        };
    }

    private async void OnProjectRowClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ProjectWorkspace workspace } btn)
        {
            return;
        }

        bool nextState = !workspace.IsGuardAttached;
        btn.IsEnabled = false;
        try
        {
            // Keep menu open on project toggle so multiple projects can be toggled in one visit.
            await _onToggleWorkspaceGuard(workspace, nextState).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TraySubmenu", "Failed toggling project guard from tray submenu.", ex);
        }
        finally
        {
            if (!_disposed)
            {
                btn.IsEnabled = true;
                if (ProjectsListPanel.Children.Contains(btn))
                {
                    RebuildProjectsRows();
                }
            }
        }
    }

    private void OnAddProjectClick(object sender, RoutedEventArgs e)
    {
        _onRequestCloseAll();
        _onAddProject();
    }

    private async void OnSelectCliModeClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag } ||
            !Enum.TryParse<CliExecutionMode>(tag, ignoreCase: true, out var targetMode))
        {
            return;
        }

        _cliMode = targetMode;
        UpdateCliModeVisuals();

        try
        {
            await _onSelectCliMode(targetMode).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TraySubmenu", "Failed setting CLI execution mode from tray submenu.", ex);
        }

        // Visual feedback tick (150ms) before dismissing both primary and submenu windows.
        await Task.Delay(150).ConfigureAwait(true);
        if (!_disposed)
        {
            _onRequestCloseAll();
        }
    }

    private void UpdateCliModeVisuals()
    {
        var transparent = new SolidColorBrush(Colors.Transparent);
        var mutedStroke = App.GetThemeBrush("OnSurfaceVariantBrush");

        void SetDot(Ellipse dot, bool active, string activeBrushKey)
        {
            dot.Fill = active ? App.GetThemeBrush(activeBrushKey) : transparent;
            dot.Stroke = active ? App.GetThemeBrush(activeBrushKey) : mutedStroke;
            dot.StrokeThickness = active ? 0 : 1;
        }

        SetDot(PolicyAskUserDot, _cliMode == CliExecutionMode.AskUser, "AskBrush");
        SetDot(PolicyAllowDot, _cliMode == CliExecutionMode.Allow, "AllowedBrush");
        SetDot(PolicyBlockDot, _cliMode == CliExecutionMode.Block, "BlockedBrush");
    }

    public void ScrollByWheelDelta(int wheelDelta)
    {
        if (_disposed || _activeKind != TraySubmenuKind.Projects)
        {
            return;
        }

        try
        {
            double nextOffset = Math.Clamp(
                ProjectsScrollViewer.VerticalOffset - ((wheelDelta / 120.0) * 24.0),
                0,
                ProjectsScrollViewer.ScrollableHeight);
            ProjectsScrollViewer.ChangeView(null, nextOffset, null, disableAnimation: true);
        }
        catch
        {
        }
    }

    private void ConfigureChrome()
    {
        TrayWin32Interop.ConfigureBorderlessToolWindow(
            this,
            ProjectsSubmenuBorder,
            "TraySubmenu",
            out _hwnd,
            PolicySubmenuBorder);
    }

    private void AttachSubclassHook()
    {
        if (_hwnd == nint.Zero || _subclassProc is not null)
        {
            return;
        }

        _subclassProc = SubclassWndProc;
        _prevWndProc = TrayWin32Interop.SetWindowLongPtrW(
            _hwnd,
            TrayWin32Interop.GwlpWndProc,
            Marshal.GetFunctionPointerForDelegate(_subclassProc));
    }

    private void UnhookSubclass()
    {
        if (_hwnd != nint.Zero && _prevWndProc != nint.Zero)
        {
            _ = TrayWin32Interop.SetWindowLongPtrW(_hwnd, TrayWin32Interop.GwlpWndProc, _prevWndProc);
            _prevWndProc = nint.Zero;
        }

        _subclassProc = null;
    }

    private nint SubclassWndProc(nint hWnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (!_disposed)
            {
                if (msg == WmNcCalcSize && wParam != 0)
                {
                    return 0;
                }

                if (msg == WmEraseBkgnd)
                {
                    PaintBackgroundForErase(hWnd, unchecked((nint)wParam));
                    return 1;
                }

                if (msg == TrayWin32Interop.WmMouseActivate)
                {
                    return TrayWin32Interop.MaNoActivate;
                }

                if (msg == TrayWin32Interop.WmActivate &&
                    (wParam & 0xFFFF) == 0 &&
                    AppWindow?.IsVisible == true)
                {
                    _ = TrayWin32Interop.SetWindowPos(
                        hWnd,
                        TrayWin32Interop.HwndTopMost,
                        0, 0, 0, 0,
                        TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | TrayWin32Interop.SwpNoActivate);
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TraySubmenu", "Exception inside TraySubmenuWindow SubclassWndProc.", ex);
        }

        nint prev = _prevWndProc;
        return prev != nint.Zero
            ? TrayWin32Interop.CallWindowProcW(prev, hWnd, msg, wParam, lParam)
            : TrayWin32Interop.DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (!App.IsShuttingDown && !_disposed)
        {
            args.Cancel = true;
            _onRequestCloseAll();
        }
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated &&
            !_disposed &&
            AppWindow?.IsVisible == true &&
            _hwnd != nint.Zero)
        {
            _ = TrayWin32Interop.SetWindowPos(
                _hwnd,
                TrayWin32Interop.HwndTopMost,
                0, 0, 0, 0,
                TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | TrayWin32Interop.SwpNoActivate);
        }
    }

    private void OnSubmenuRootPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        if (!_disposed)
        {
            _onPointerEntered?.Invoke();
        }
    }

    private void OnSubmenuRootPointerExited(object sender, PointerRoutedEventArgs e)
    {
        if (!_disposed)
        {
            _onPointerExited?.Invoke();
        }
    }

    private void OnRootPreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape)
        {
            e.Handled = true;
            _onRequestCloseAll();
        }
    }

    private void StripNonClientStylesOnce()
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        nint style = TrayWin32Interop.GetWindowLongPtrW(_hwnd, GwlStyle);
        style &= ~(WsCaption | WsThickFrame | WsBorder | WsDlgFrame);
        _ = TrayWin32Interop.SetWindowLongPtrW(_hwnd, GwlStyle, style);

        nint exStyle = TrayWin32Interop.GetWindowLongPtrW(_hwnd, TrayWin32Interop.GwlExStyle);
        exStyle &= ~(WsExDlgModalFrame | WsExWindowEdge | WsExClientEdge | TrayWin32Interop.WsExAppWindow);
        exStyle |= TrayWin32Interop.WsExToolWindow | TrayWin32Interop.WsExNoActivate;
        _ = TrayWin32Interop.SetWindowLongPtrW(_hwnd, TrayWin32Interop.GwlExStyle, exStyle);

        _ = TrayWin32Interop.SetWindowPos(
            _hwnd,
            nint.Zero,
            0, 0, 0, 0,
            TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | SwpNoZOrder | TrayWin32Interop.SwpNoActivate | TrayWin32Interop.SwpFrameChanged);
    }

    private void ApplyCrispDwmChrome(bool isDark, Brush? resolvedOutlineBrush = null)
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        bool hardwareRounded = false;
        try
        {
            int darkMode = isDark ? 1 : 0;
            _ = DwmSetWindowAttribute(_hwnd, DwmwaUseImmersiveDarkMode, ref darkMode, sizeof(int));

            int cornerPref = DwmwcpRound;
            int hr = DwmSetWindowAttribute(_hwnd, DwmwaWindowCornerPreference, ref cornerPref, sizeof(int));
            hardwareRounded = hr == 0;

            int borderNone = DwmwaColorNone;
            _ = DwmSetWindowAttribute(_hwnd, DwmwaBorderColor, ref borderNone, sizeof(int));
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TraySubmenu", "DwmSetWindowAttribute chrome update failed.", ex);
        }

        var cornerRadius = hardwareRounded ? new CornerRadius(8) : new CornerRadius(0);
        var borderThickness = new Thickness(1);
        var outlineBrush = resolvedOutlineBrush ?? ResolveThemeBrush(isDark, "OutlineBrush", isDark ? OutlineColorDark : OutlineColorLight);
        ProjectsSubmenuBorder.CornerRadius = cornerRadius;
        ProjectsSubmenuBorder.BorderThickness = borderThickness;
        ProjectsSubmenuBorder.BorderBrush = outlineBrush;
        PolicySubmenuBorder.CornerRadius = cornerRadius;
        PolicySubmenuBorder.BorderThickness = borderThickness;
        PolicySubmenuBorder.BorderBrush = outlineBrush;
    }

    private void SetCloak(bool cloaked)
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        try
        {
            int value = cloaked ? 1 : 0;
            _ = DwmSetWindowAttribute(_hwnd, DwmwaCloak, ref value, sizeof(int));
        }
        catch
        {
        }
    }

    private void DetachPendingUncloak()
    {
        if (_uncloakRenderingHandler is not null)
        {
            CompositionTarget.Rendering -= _uncloakRenderingHandler;
            _uncloakRenderingHandler = null;
        }
    }

    private void ScheduleAtomicUncloak(int generation)
    {
        DetachPendingUncloak();

        int renderTicks = 0;
        bool uncloaked = false;

        void TryUncloak()
        {
            if (uncloaked || _disposed || generation != _showGeneration)
            {
                return;
            }

            uncloaked = true;
            DetachPendingUncloak();
            if (AppWindow?.IsVisible == true)
            {
                SetCloak(false);
            }
        }

        _uncloakRenderingHandler = (_, _) =>
        {
            if (_disposed || generation != _showGeneration)
            {
                DetachPendingUncloak();
                return;
            }

            renderTicks++;
            if (renderTicks >= 2)
            {
                TryUncloak();
            }
        };

        CompositionTarget.Rendering += _uncloakRenderingHandler;

        _ = Task.Delay(50).ContinueWith(_ =>
        {
            DispatcherQueue?.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, TryUncloak);
        }, TaskScheduler.Default);
    }

    private static Brush ResolveThemeBrush(bool isDark, string key, Color fallbackColor)
    {
        string themeKey = isDark ? "Dark" : "Light";
        if (Application.Current?.Resources is { } rootResources &&
            TryFindBrushInDictionary(rootResources, themeKey, key, out var brush) &&
            brush is not null)
        {
            return brush;
        }

        return new SolidColorBrush(fallbackColor);
    }

    private static bool TryFindBrushInDictionary(ResourceDictionary dict, string themeKey, string key, out Brush? value)
    {
        if (dict.ThemeDictionaries.TryGetValue(themeKey, out object? themeDictObj) &&
            themeDictObj is ResourceDictionary themeDict &&
            themeDict.TryGetValue(key, out object? found) &&
            found is Brush typed)
        {
            value = typed;
            return true;
        }

        for (int i = dict.MergedDictionaries.Count - 1; i >= 0; i--)
        {
            if (TryFindBrushInDictionary(dict.MergedDictionaries[i], themeKey, key, out value))
            {
                return true;
            }
        }

        value = null;
        return false;
    }

    private void PaintBackgroundForErase(nint hWnd, nint hdc)
    {
        if (hdc == nint.Zero || !GetClientRect(hWnd, out var rect))
        {
            return;
        }

        nint brush = CreateSolidBrush(_isDarkMode ? SurfaceColorRefDark : SurfaceColorRefLight);
        if (brush == nint.Zero)
        {
            return;
        }

        try
        {
            _ = FillRect(hdc, ref rect, brush);
        }
        finally
        {
            _ = DeleteObject(brush);
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int dwAttribute, ref int pvAttribute, int cbAttribute);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetClientRect(nint hWnd, out TrayWin32Interop.RECT lpRect);

    [DllImport("user32.dll")]
    private static extern int FillRect(nint hDC, ref TrayWin32Interop.RECT lprc, nint hbr);

    [DllImport("gdi32.dll")]
    private static extern nint CreateSolidBrush(uint color);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(nint hObject);
}
