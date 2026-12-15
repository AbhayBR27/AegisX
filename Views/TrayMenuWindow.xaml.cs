using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Helpers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.Graphics;
using Windows.System;
using Windows.UI;

namespace AegisX.Views;

/// <summary>
/// Compact, pre-warmed WinUI 3 primary tray menu (148px) with right-opening
/// companion submenus (<see cref="TraySubmenuWindow"/>), 4-edge taskbar &amp; overflow anchoring,
/// Auto-Hide taskbar immunity, and 0ms <c>WH_MOUSE_LL</c> outside-click dismissal.
/// </summary>
public sealed partial class TrayMenuWindow : Window
{
    private const int MainWidthDip = 148;
    private const int SubmenuGapDip = 3;
    private const int AnchorGapDip = 6;
    private const int EdgeMarginDip = 6;
    private const long OpenGraceMs = 150;
    private const int HoverOpenDelayNormalMs = 75;
    private const int HoverOpenDelayDiagonalMs = 180;
    private const int HoverCloseDelayRowMs = 120;
    private const int HoverCloseDelayBridgeMs = 200;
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

    private readonly Action _onOpenApp;
    private readonly Action _onOpenSettings;
    private readonly Action _onAddProject;
    private readonly Func<ProjectWorkspace, bool, Task> _onToggleWorkspaceGuard;
    private readonly Func<CliExecutionMode, Task> _onSetCliMode;
    private readonly Func<Task> _onExitApp;
    private readonly TraySubmenuWindow _submenuWindow;

    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _submenuOpenTimer;
    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _submenuCloseTimer;
    private TraySubmenuKind _pendingSubmenuKind = TraySubmenuKind.None;
    private bool _closeOnlyWhenOutsideAll = true;
    private TrayWin32Interop.POINT? _prevCursorPos;
    private TrayWin32Interop.POINT? _lastCursorPos;

    private TrayWin32Interop.WndProcDelegate? _subclassProc;
    private nint _prevWndProc;
    private TrayWin32Interop.LowLevelHookProc? _mouseHookProc;
    private nint _mouseHookHandle;
    private TrayWin32Interop.LowLevelHookProc? _keyboardHookProc;
    private nint _keyboardHookHandle;
    private nint _hwnd;

    private bool _daemonConnected;
    private CliExecutionMode _cliMode = CliExecutionMode.Allow;
    private ElementTheme _currentTheme = ElementTheme.Light;
    private bool _isDarkMode;
    private bool? _lastAppliedDarkMode;
    private bool? _lastAppliedTransparency;
    private int _showGeneration;
    private EventHandler<object>? _uncloakRenderingHandler;
    private IReadOnlyList<ProjectWorkspace> _workspaces = Array.Empty<ProjectWorkspace>();
    private TraySubmenuKind _activeSubmenu = TraySubmenuKind.None;

    private long _openedAtTick;
    private PointInt32 _basePrimaryPos;
    private SizeInt32 _primarySizePx = new(MainWidthDip, 136);
    private TrayWin32Interop.RECT _lastWorkArea = new() { Left = 0, Top = 0, Right = 1920, Bottom = 1040 };
    private bool _disposed;

    public bool IsDisposed => _disposed;

    private bool IsWithinOpenGrace => Environment.TickCount64 - _openedAtTick < OpenGraceMs;

    public TrayMenuWindow(
        Action onOpenApp,
        Action onOpenSettings,
        Action onAddProject,
        Func<ProjectWorkspace, bool, Task> onToggleWorkspaceGuard,
        Func<CliExecutionMode, Task> onSetCliMode,
        Func<Task> onExitApp)
    {
        _onOpenApp = onOpenApp ?? throw new ArgumentNullException(nameof(onOpenApp));
        _onOpenSettings = onOpenSettings ?? throw new ArgumentNullException(nameof(onOpenSettings));
        _onAddProject = onAddProject ?? throw new ArgumentNullException(nameof(onAddProject));
        _onToggleWorkspaceGuard = onToggleWorkspaceGuard ?? throw new ArgumentNullException(nameof(onToggleWorkspaceGuard));
        _onSetCliMode = onSetCliMode ?? throw new ArgumentNullException(nameof(onSetCliMode));
        _onExitApp = onExitApp ?? throw new ArgumentNullException(nameof(onExitApp));

        InitializeComponent();
        TrayWin32Interop.ConfigureBorderlessToolWindow(this, PrimaryMenuBorder, "TrayMenu", out _hwnd);
        AttachSubclassHook();
        StripNonClientStylesOnce();
        SetCloak(true);

        _submenuWindow = new TraySubmenuWindow(
            onToggleWorkspaceGuard: _onToggleWorkspaceGuard,
            onAddProject: _onAddProject,
            onSelectCliMode: _onSetCliMode,
            onRequestCloseAll: HideMenu,
            onPointerEntered: OnSubmenuWindowPointerEntered,
            onPointerExited: OnSubmenuWindowPointerExited);

        InitializeHoverTimers();
        ApplyTheme(App.EffectiveTheme);

        AppWindow.Closing += OnAppWindowClosing;
        Activated += OnWindowActivated;
        Closed += (_, _) =>
        {
            _disposed = true;
            unchecked { _showGeneration++; }
            DetachPendingUncloak();
            DisposeHoverTimers();
            AppWindow.Closing -= OnAppWindowClosing;
            Activated -= OnWindowActivated;
            UnhookInputHooks();
            UnhookSubclass();
            _submenuWindow.DestroyForShutdown();
        };
    }

    public void Prewarm(
        ElementTheme theme,
        bool daemonConnected,
        CliExecutionMode cliMode,
        IReadOnlyList<ProjectWorkspace> workspaces)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _workspaces = workspaces ?? Array.Empty<ProjectWorkspace>();
            SetCloak(true);
            UpdateLiveState(daemonConnected, cliMode);
            ApplyTheme(theme);
            RootHost.UpdateLayout();
            AppWindow.MoveAndResize(new RectInt32(-32000, -32000, MainWidthDip, 140));
            AppWindow.Hide();

            _submenuWindow.Prewarm(theme, _workspaces, cliMode);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "TrayMenuWindow prewarm encountered a non-fatal error.", ex);
        }
    }

    public void ShowNearTrayAnchor(
        TrayMenuAnchor anchor,
        ElementTheme theme,
        bool daemonConnected,
        CliExecutionMode cliMode,
        IReadOnlyList<ProjectWorkspace> workspaces)
    {
        if (_disposed)
        {
            return;
        }

        _openedAtTick = Environment.TickCount64;
        int showGen = unchecked(++_showGeneration);
        DetachPendingUncloak();
        StopHoverTimers();
        _prevCursorPos = null;
        _lastCursorPos = null;

        try
        {
            _workspaces = workspaces ?? Array.Empty<ProjectWorkspace>();
            SetCloak(true);
            HideSubmenuCore();
            UpdateLiveState(daemonConnected, cliMode);
            ApplyTheme(theme);

            var cursor = new TrayWin32Interop.POINT { X = anchor.CursorPos.X, Y = anchor.CursorPos.Y };
            if (cursor.X == 0 && cursor.Y == 0 && TrayWin32Interop.GetCursorPos(out var liveCursor))
            {
                cursor = liveCursor;
            }
            _lastCursorPos = cursor;

            PositionPrimaryNearAnchor(anchor.IconRect, cursor);

            // Show without activating so Explorer keeps the system tray and Overflow (^) flyout open.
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
            _openedAtTick = Environment.TickCount64;
            InstallInputHooks();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "Failed to show compact WinUI 3 tray menu.", ex);
        }
    }

    public void HideMenu()
    {
        unchecked { _showGeneration++; }
        DetachPendingUncloak();
        StopHoverTimers();
        UnhookInputHooks();

        if (_disposed)
        {
            return;
        }

        HideSubmenuCore();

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
        HideMenu();
        DisposeHoverTimers();
        UnhookInputHooks();
        UnhookSubclass();
        _submenuWindow.DestroyForShutdown();
        try
        {
            Close();
        }
        catch
        {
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
            _submenuWindow?.ApplyTheme(theme);
            return;
        }

        RootHost.RequestedTheme = isDark ? ElementTheme.Dark : ElementTheme.Light;

        if (SystemBackdrop is not null)
        {
            SystemBackdrop = null;
        }

        var surfaceBrush = ResolveThemeBrush(isDark, "SurfaceContainerBrush", isDark ? SurfaceColorDark : SurfaceColorLight);
        var outlineBrush = ResolveThemeBrush(isDark, "OutlineBrush", isDark ? OutlineColorDark : OutlineColorLight);
        RootHost.Background = surfaceBrush;
        PrimaryMenuBorder.Background = surfaceBrush;
        PrimaryMenuBorder.BorderBrush = outlineBrush;

        ApplyCrispDwmChrome(isDark, outlineBrush);
        _lastAppliedDarkMode = isDark;
        _lastAppliedTransparency = false;

        UpdateLiveState(_daemonConnected, _cliMode);
        UpdateParentHighlight();
        _submenuWindow?.ApplyTheme(theme);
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
            AegisClientLogger.Warn("TrayMenu", "DwmSetWindowAttribute chrome update failed.", ex);
        }

        PrimaryMenuBorder.CornerRadius = hardwareRounded ? new CornerRadius(8) : new CornerRadius(0);
        PrimaryMenuBorder.BorderThickness = new Thickness(1);
        PrimaryMenuBorder.BorderBrush = resolvedOutlineBrush ?? ResolveThemeBrush(isDark, "OutlineBrush", isDark ? OutlineColorDark : OutlineColorLight);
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

    public void UpdateLiveState(bool daemonConnected, CliExecutionMode cliMode)
    {
        _daemonConnected = daemonConnected;
        _cliMode = cliMode;

        ConnectionDot.Fill = App.GetThemeBrush(daemonConnected ? "AllowedBrush" : "BlockedBrush");
        _submenuWindow?.UpdateCliMode(cliMode);
    }

    public void UpdateWorkspaces(IReadOnlyList<ProjectWorkspace> workspaces)
    {
        _workspaces = workspaces ?? Array.Empty<ProjectWorkspace>();
        if (_disposed)
        {
            return;
        }

        if (_activeSubmenu == TraySubmenuKind.Projects && _submenuWindow.IsVisible)
        {
            OpenOrSwapSubmenu(TraySubmenuKind.Projects);
        }
        else
        {
            _submenuWindow.UpdateProjects(_workspaces);
        }
    }

    private void PositionPrimaryNearAnchor(TrayRect? iconRect, TrayWin32Interop.POINT cursor)
    {
        double scale = TrayWin32Interop.GetDpiScale(_hwnd);

        RootHost.UpdateLayout();
        PrimaryMenuBorder.Measure(new Size(MainWidthDip, double.PositiveInfinity));

        double measuredH = PrimaryMenuBorder.DesiredSize.Height;
        double logicalH = double.IsFinite(measuredH) && measuredH > 0 ? measuredH : 136.0;

        int wPx = (int)Math.Ceiling(MainWidthDip * scale);
        int hPx = Math.Max((int)Math.Ceiling(logicalH * scale), 100);
        int gapPx = (int)Math.Ceiling(AnchorGapDip * scale);
        int marginPx = (int)Math.Ceiling(EdgeMarginDip * scale);

        TrayWin32Interop.GetMonitorBounds(cursor, out _, out var work);
        _lastWorkArea = work;

        bool hasTaskbar = TrayWin32Interop.TryGetTaskbarInfo(out uint dock, out var taskbarRect, out bool isAutoHide);
        if (!hasTaskbar)
        {
            dock = TrayWin32Interop.TaskbarEdgeBottom;
        }

        TrayWin32Interop.RECT anchorRect;
        bool insideOverflow = TrayWin32Interop.TryGetVisibleOverflowRect(out var overflowRect) &&
                              (TrayWin32Interop.PtInRect(overflowRect, cursor, pad: 4) ||
                               (iconRect is { } ir &&
                                TrayWin32Interop.PtInRect(overflowRect, new TrayWin32Interop.POINT { X = (ir.Left + ir.Right) / 2, Y = (ir.Top + ir.Bottom) / 2 }, pad: 4)));

        if (insideOverflow)
        {
            anchorRect = overflowRect;
        }
        else if (iconRect is { } rawIcon)
        {
            anchorRect = new TrayWin32Interop.RECT
            {
                Left = rawIcon.Left,
                Top = rawIcon.Top,
                Right = rawIcon.Right,
                Bottom = rawIcon.Bottom
            };
        }
        else
        {
            anchorRect = new TrayWin32Interop.RECT
            {
                Left = cursor.X,
                Top = cursor.Y,
                Right = cursor.X,
                Bottom = cursor.Y
            };
        }

        // If Auto-Hide taskbar is extended and covers anchor edge, clear the taskbar rect as well.
        if (isAutoHide && hasTaskbar && !insideOverflow)
        {
            switch (dock)
            {
                case TrayWin32Interop.TaskbarEdgeLeft:
                    anchorRect.Right = Math.Max(anchorRect.Right, taskbarRect.Right);
                    break;
                case TrayWin32Interop.TaskbarEdgeTop:
                    anchorRect.Bottom = Math.Max(anchorRect.Bottom, taskbarRect.Bottom);
                    break;
                case TrayWin32Interop.TaskbarEdgeRight:
                    anchorRect.Left = Math.Min(anchorRect.Left, taskbarRect.Left);
                    break;
                default:
                    anchorRect.Top = Math.Min(anchorRect.Top, taskbarRect.Top);
                    break;
            }
        }

        int centerX = (anchorRect.Left + anchorRect.Right) / 2;
        int centerY = (anchorRect.Top + anchorRect.Bottom) / 2;

        int x = dock switch
        {
            TrayWin32Interop.TaskbarEdgeLeft => Math.Max(work.Left, anchorRect.Right) + gapPx,
            TrayWin32Interop.TaskbarEdgeRight => Math.Min(work.Right, anchorRect.Left) - wPx - gapPx,
            _ => centerX - (wPx / 2)
        };

        int y = dock switch
        {
            TrayWin32Interop.TaskbarEdgeTop => Math.Max(work.Top, anchorRect.Bottom) + gapPx,
            TrayWin32Interop.TaskbarEdgeBottom => Math.Min(work.Bottom, anchorRect.Top) - hPx - gapPx,
            _ => centerY - (hPx / 2)
        };

        int minX = work.Left + marginPx;
        int minY = work.Top + marginPx;
        int maxX = Math.Max(minX, work.Right - wPx - marginPx);
        int maxY = Math.Max(minY, work.Bottom - hPx - marginPx);
        x = Math.Clamp(x, minX, maxX);
        y = Math.Clamp(y, minY, maxY);

        _basePrimaryPos = new PointInt32(x, y);
        _primarySizePx = new SizeInt32(wPx, hPx);

        AppWindow.MoveAndResize(new RectInt32(x, y, wPx, hPx));
        if (_hwnd != nint.Zero)
        {
            _ = TrayWin32Interop.SetWindowPos(
                _hwnd,
                TrayWin32Interop.HwndTopMost,
                0, 0, 0, 0,
                TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | TrayWin32Interop.SwpNoActivate);
        }
    }

    private void ToggleSubmenu(TraySubmenuKind kind)
    {
        if (_activeSubmenu == kind && _submenuWindow.IsVisible)
        {
            HideSubmenuCore();
            RestorePrimaryToBasePosition();
            return;
        }

        OpenOrSwapSubmenu(kind);
    }

    private void OpenOrSwapSubmenu(TraySubmenuKind kind)
    {
        if (_disposed || kind == TraySubmenuKind.None)
        {
            return;
        }

        _activeSubmenu = kind;
        UpdateParentHighlight();

        double scale = TrayWin32Interop.GetDpiScale(_hwnd);
        int gapPx = (int)Math.Ceiling(SubmenuGapDip * scale);
        int marginPx = (int)Math.Ceiling(EdgeMarginDip * scale);

        SizeInt32 subSize = _submenuWindow.PrepareAndMeasure(
            kind,
            _currentTheme,
            _workspaces,
            _cliMode,
            _lastWorkArea,
            scale);

        int primaryX = _basePrimaryPos.X;
        int primaryY = _basePrimaryPos.Y;
        int desiredSubX = primaryX + _primarySizePx.Width + gapPx;
        int maxAllowedRight = _lastWorkArea.Right - marginPx;

        // Nudge primary menu left only while the right-side submenu would clip rcWork.
        if (desiredSubX + subSize.Width > maxAllowedRight)
        {
            int overflow = (desiredSubX + subSize.Width) - maxAllowedRight;
            int minX = _lastWorkArea.Left + marginPx;
            primaryX = Math.Max(minX, primaryX - overflow);
            desiredSubX = primaryX + _primarySizePx.Width + gapPx;
        }

        if (!_hwnd.Equals(nint.Zero) &&
            (!TrayWin32Interop.GetWindowRect(_hwnd, out var curRect) || curRect.Left != primaryX || curRect.Top != primaryY))
        {
            MovePrimaryWindow(primaryX, primaryY);
        }

        Button anchorButton = kind == TraySubmenuKind.Projects ? BtnProjects : BtnPolicy;
        int offsetYPx = GetRowOffsetYPx(anchorButton, scale);
        int desiredSubY = primaryY + offsetYPx - (int)Math.Round(3 * scale);
        int minSubY = _lastWorkArea.Top + marginPx;
        int maxSubY = Math.Max(minSubY, _lastWorkArea.Bottom - subSize.Height - marginPx);
        int clampedSubY = Math.Clamp(desiredSubY, minSubY, maxSubY);

        _submenuWindow.ShowAt(new RectInt32(desiredSubX, clampedSubY, subSize.Width, subSize.Height));
    }

    private int GetRowOffsetYPx(FrameworkElement rowElement, double scale)
    {
        try
        {
            var pt = rowElement.TransformToVisual(RootHost).TransformPoint(new Point(0, 0));
            if (double.IsFinite(pt.Y) && pt.Y >= 0)
            {
                return (int)Math.Round(pt.Y * scale);
            }
        }
        catch
        {
        }

        return ReferenceEquals(rowElement, BtnProjects)
            ? (int)Math.Round(32 * scale)
            : (int)Math.Round(56 * scale);
    }

    private void HideSubmenuCore()
    {
        _submenuCloseTimer?.Stop();
        _activeSubmenu = TraySubmenuKind.None;
        UpdateParentHighlight();
        _submenuWindow.HideSubmenu();
    }

    private void RestorePrimaryToBasePosition()
    {
        if (_hwnd != nint.Zero &&
            TrayWin32Interop.GetWindowRect(_hwnd, out var curRect) &&
            curRect.Left == _basePrimaryPos.X &&
            curRect.Top == _basePrimaryPos.Y)
        {
            return;
        }

        MovePrimaryWindow(_basePrimaryPos.X, _basePrimaryPos.Y);
    }

    private void MovePrimaryWindow(int x, int y)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            AppWindow.MoveAndResize(new RectInt32(x, y, _primarySizePx.Width, _primarySizePx.Height));
        }
        catch
        {
        }
    }

    private void UpdateParentHighlight()
    {
        var transparent = new SolidColorBrush(Colors.Transparent);
        var activeBrush = ResolveThemeBrush(_isDarkMode, "SurfaceContainerHighBrush", _isDarkMode ? Color.FromArgb(0xFF, 0x33, 0x3A, 0x34) : Color.FromArgb(0xFF, 0xEC, 0xF0, 0xEA));
        BtnProjects.Background = _activeSubmenu == TraySubmenuKind.Projects ? activeBrush : transparent;
        BtnPolicy.Background = _activeSubmenu == TraySubmenuKind.Policy ? activeBrush : transparent;
    }

    private void InitializeHoverTimers()
    {
        if (DispatcherQueue is null)
        {
            return;
        }

        _submenuOpenTimer = DispatcherQueue.CreateTimer();
        _submenuOpenTimer.IsRepeating = false;
        _submenuOpenTimer.Tick += OnSubmenuOpenTimerTick;

        _submenuCloseTimer = DispatcherQueue.CreateTimer();
        _submenuCloseTimer.IsRepeating = false;
        _submenuCloseTimer.Tick += OnSubmenuCloseTimerTick;
    }

    private void StopHoverTimers()
    {
        _pendingSubmenuKind = TraySubmenuKind.None;
        _submenuOpenTimer?.Stop();
        _submenuCloseTimer?.Stop();
    }

    private void DisposeHoverTimers()
    {
        StopHoverTimers();
        if (_submenuOpenTimer is not null)
        {
            _submenuOpenTimer.Tick -= OnSubmenuOpenTimerTick;
            _submenuOpenTimer = null;
        }

        if (_submenuCloseTimer is not null)
        {
            _submenuCloseTimer.Tick -= OnSubmenuCloseTimerTick;
            _submenuCloseTimer = null;
        }
    }

    private void RecordCursorSample()
    {
        if (!TrayWin32Interop.GetCursorPos(out var pt))
        {
            return;
        }

        if (_lastCursorPos is null || _lastCursorPos.Value.X != pt.X || _lastCursorPos.Value.Y != pt.Y)
        {
            _prevCursorPos = _lastCursorPos;
            _lastCursorPos = pt;
        }
    }

    private bool IsMovingTowardOpenSubmenu()
    {
        if (_prevCursorPos is not { } p0 ||
            _lastCursorPos is not { } p1 ||
            _hwnd == nint.Zero ||
            !_submenuWindow.IsVisible ||
            _submenuWindow.Hwnd == nint.Zero ||
            !TrayWin32Interop.GetWindowRect(_hwnd, out var mainRect) ||
            !TrayWin32Interop.GetWindowRect(_submenuWindow.Hwnd, out var subRect))
        {
            return false;
        }

        int dx = p1.X - p0.X;
        int dy = p1.Y - p0.Y;
        if (dx == 0)
        {
            return false;
        }

        int mainCenterX = (mainRect.Left + mainRect.Right) / 2;
        int subCenterX = (subRect.Left + subRect.Right) / 2;
        bool movingTowardSubmenuSide = subCenterX >= mainCenterX ? dx > 0 : dx < 0;
        return movingTowardSubmenuSide && Math.Abs(dx) >= Math.Abs(dy) * 0.35;
    }

    private void ScheduleSubmenuOpen(TraySubmenuKind targetKind)
    {
        if (_disposed || AppWindow?.IsVisible != true)
        {
            return;
        }

        RecordCursorSample();
        _submenuCloseTimer?.Stop();

        if (_activeSubmenu == targetKind && _submenuWindow.IsVisible)
        {
            _pendingSubmenuKind = TraySubmenuKind.None;
            _submenuOpenTimer?.Stop();
            return;
        }

        bool anotherSubmenuOpen = _activeSubmenu != TraySubmenuKind.None && _activeSubmenu != targetKind && _submenuWindow.IsVisible;
        int delayMs = anotherSubmenuOpen && IsMovingTowardOpenSubmenu()
            ? HoverOpenDelayDiagonalMs
            : HoverOpenDelayNormalMs;

        _pendingSubmenuKind = targetKind;
        if (_submenuOpenTimer is null)
        {
            InitializeHoverTimers();
        }

        if (_submenuOpenTimer is not null)
        {
            _submenuOpenTimer.Stop();
            _submenuOpenTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _submenuOpenTimer.Start();
        }
    }

    private void ScheduleSubmenuClose(int delayMs, bool onlyWhenOutsideAll)
    {
        if (_disposed || AppWindow?.IsVisible != true)
        {
            return;
        }

        if (_activeSubmenu == TraySubmenuKind.None && !_submenuWindow.IsVisible)
        {
            return;
        }

        _closeOnlyWhenOutsideAll = onlyWhenOutsideAll;
        if (_submenuCloseTimer is null)
        {
            InitializeHoverTimers();
        }

        if (_submenuCloseTimer is not null)
        {
            _submenuCloseTimer.Stop();
            _submenuCloseTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _submenuCloseTimer.Start();
        }
    }

    private void OnSubmenuOpenTimerTick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args)
    {
        sender.Stop();
        TraySubmenuKind target = _pendingSubmenuKind;
        _pendingSubmenuKind = TraySubmenuKind.None;

        if (_disposed || AppWindow?.IsVisible != true || target == TraySubmenuKind.None)
        {
            return;
        }

        OpenOrSwapSubmenu(target);
    }

    private void OnSubmenuCloseTimerTick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args)
    {
        sender.Stop();
        if (_disposed || AppWindow?.IsVisible != true)
        {
            return;
        }

        if (TrayWin32Interop.GetCursorPos(out var pt))
        {
            _ = IsPointInsideSubmenuOrBridge(pt, out bool inMain, out bool inSub, out bool inBridge);
            if (inSub || inBridge)
            {
                return;
            }

            if (inMain && (_closeOnlyWhenOutsideAll || IsPointInsideActiveTriggerRow(pt)))
            {
                return;
            }
        }

        HideSubmenuCore();
        RestorePrimaryToBasePosition();
    }

    private bool IsPointInsideActiveTriggerRow(TrayWin32Interop.POINT pt)
    {
        Button? trigger = _activeSubmenu switch
        {
            TraySubmenuKind.Projects => BtnProjects,
            TraySubmenuKind.Policy => BtnPolicy,
            _ => null
        };

        if (trigger is null || _hwnd == nint.Zero || !TrayWin32Interop.GetWindowRect(_hwnd, out var mainRect))
        {
            return false;
        }

        try
        {
            double scale = TrayWin32Interop.GetDpiScale(_hwnd);
            var topLeft = trigger.TransformToVisual(RootHost).TransformPoint(new Point(0, 0));
            int left = mainRect.Left + (int)Math.Floor(topLeft.X * scale);
            int top = mainRect.Top + (int)Math.Floor(topLeft.Y * scale);
            int right = left + (int)Math.Ceiling(trigger.ActualWidth * scale);
            int bottom = top + (int)Math.Ceiling(trigger.ActualHeight * scale);
            return pt.X >= left && pt.X <= right && pt.Y >= top && pt.Y <= bottom;
        }
        catch
        {
            return false;
        }
    }

    private void OnPrimaryPointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (!_disposed)
        {
            RecordCursorSample();
        }
    }

    private void OnPrimaryPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        if (!_disposed)
        {
            RecordCursorSample();
            if (_closeOnlyWhenOutsideAll)
            {
                _submenuCloseTimer?.Stop();
            }
        }
    }

    private void OnPrimaryPointerExited(object sender, PointerRoutedEventArgs e)
    {
        if (!_disposed)
        {
            ScheduleSubmenuClose(HoverCloseDelayBridgeMs, onlyWhenOutsideAll: true);
        }
    }

    private void OnProjectsPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        ScheduleSubmenuOpen(TraySubmenuKind.Projects);
    }

    private void OnPolicyPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        ScheduleSubmenuOpen(TraySubmenuKind.Policy);
    }

    private void OnNonSubmenuRowPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        RecordCursorSample();
        _pendingSubmenuKind = TraySubmenuKind.None;
        _submenuOpenTimer?.Stop();

        int delayMs = IsMovingTowardOpenSubmenu() ? HoverCloseDelayBridgeMs : HoverCloseDelayRowMs;
        ScheduleSubmenuClose(delayMs, onlyWhenOutsideAll: false);
    }

    private void OnSubmenuWindowPointerEntered()
    {
        if (_disposed)
        {
            return;
        }

        _pendingSubmenuKind = TraySubmenuKind.None;
        _submenuOpenTimer?.Stop();
        _submenuCloseTimer?.Stop();
    }

    private void OnSubmenuWindowPointerExited()
    {
        if (!_disposed)
        {
            ScheduleSubmenuClose(HoverCloseDelayBridgeMs, onlyWhenOutsideAll: true);
        }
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

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (!App.IsShuttingDown && !_disposed)
        {
            args.Cancel = true;
            HideMenu();
        }
    }

    private void InstallInputHooks()
    {
        if (_disposed)
        {
            return;
        }

        nint moduleHandle = TrayWin32Interop.GetModuleHandleW(null);

        if (_mouseHookHandle == nint.Zero)
        {
            _mouseHookProc = MouseHookCallback;
            _mouseHookHandle = TrayWin32Interop.SetWindowsHookExW(
                TrayWin32Interop.WhMouseLl,
                Marshal.GetFunctionPointerForDelegate(_mouseHookProc),
                moduleHandle,
                0);

            if (_mouseHookHandle == nint.Zero)
            {
                _mouseHookProc = null;
                AegisClientLogger.Warn("TrayMenu", $"SetWindowsHookExW(WH_MOUSE_LL) failed ({Marshal.GetLastWin32Error()}).");
            }
        }

        if (_keyboardHookHandle == nint.Zero)
        {
            _keyboardHookProc = KeyboardHookCallback;
            _keyboardHookHandle = TrayWin32Interop.SetWindowsHookExW(
                TrayWin32Interop.WhKeyboardLl,
                Marshal.GetFunctionPointerForDelegate(_keyboardHookProc),
                moduleHandle,
                0);

            if (_keyboardHookHandle == nint.Zero)
            {
                _keyboardHookProc = null;
                AegisClientLogger.Warn("TrayMenu", $"SetWindowsHookExW(WH_KEYBOARD_LL) failed ({Marshal.GetLastWin32Error()}).");
            }
        }
    }

    private void UnhookInputHooks()
    {
        nint mouseHandle = _mouseHookHandle;
        _mouseHookHandle = nint.Zero;
        if (mouseHandle != nint.Zero)
        {
            _ = TrayWin32Interop.UnhookWindowsHookEx(mouseHandle);
        }
        _mouseHookProc = null;

        nint keyboardHandle = _keyboardHookHandle;
        _keyboardHookHandle = nint.Zero;
        if (keyboardHandle != nint.Zero)
        {
            _ = TrayWin32Interop.UnhookWindowsHookEx(keyboardHandle);
        }
        _keyboardHookProc = null;
    }

    private nint MouseHookCallback(int nCode, nuint wParam, nint lParam)
    {
        try
        {
            if (nCode >= 0 && !_disposed && AppWindow?.IsVisible == true)
            {
                uint mouseMsg = unchecked((uint)wParam);
                bool isButtonDown = mouseMsg is TrayWin32Interop.WmLButtonDown
                    or TrayWin32Interop.WmRButtonDown
                    or TrayWin32Interop.WmMButtonDown
                    or TrayWin32Interop.WmXButtonDown;
                bool isButtonUp = mouseMsg is TrayWin32Interop.WmLButtonUp
                    or TrayWin32Interop.WmRButtonUp
                    or TrayWin32Interop.WmMButtonUp
                    or TrayWin32Interop.WmXButtonUp;

                if (isButtonDown || isButtonUp)
                {
                    var info = Marshal.PtrToStructure<TrayWin32Interop.MSLLHOOKSTRUCT>(lParam);
                    var hit = ClassifyHookPoint(info.pt);

                    if (hit == HookHitRegion.BridgeOnly)
                    {
                        // Swallow clicks inside the 3px gap between primary and submenu so they never reach Explorer/desktop.
                        return 1;
                    }

                    if (hit == HookHitRegion.Outside && isButtonDown && !IsWithinOpenGrace)
                    {
                        DispatcherQueue?.TryEnqueue(HideMenu);
                    }
                }
                else if (mouseMsg == TrayWin32Interop.WmMouseWheel &&
                         _submenuWindow.IsVisible &&
                         _submenuWindow.ActiveKind == TraySubmenuKind.Projects &&
                         _submenuWindow.Hwnd != nint.Zero &&
                         TrayWin32Interop.GetWindowRect(_submenuWindow.Hwnd, out var wheelSubRect))
                {
                    var info = Marshal.PtrToStructure<TrayWin32Interop.MSLLHOOKSTRUCT>(lParam);
                    if (TrayWin32Interop.PtInRect(wheelSubRect, info.pt))
                    {
                        short delta = unchecked((short)((info.mouseData >> 16) & 0xFFFF));
                        if (delta != 0)
                        {
                            DispatcherQueue?.TryEnqueue(() => _submenuWindow.ScrollByWheelDelta(delta));
                            return 1;
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "Exception inside WH_MOUSE_LL hook callback.", ex);
        }

        try
        {
            return TrayWin32Interop.CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
        }
        catch
        {
            return nint.Zero;
        }
    }

    private nint KeyboardHookCallback(int nCode, nuint wParam, nint lParam)
    {
        try
        {
            if (nCode >= 0 && !_disposed && AppWindow?.IsVisible == true)
            {
                uint keyMsg = unchecked((uint)wParam);
                if (keyMsg is TrayWin32Interop.WmKeyDown or TrayWin32Interop.WmSysKeyDown)
                {
                    var info = Marshal.PtrToStructure<TrayWin32Interop.KBDLLHOOKSTRUCT>(lParam);
                    bool altDown = (info.flags & TrayWin32Interop.LlkHfAltDown) != 0;
                    bool shouldDismiss = info.vkCode == TrayWin32Interop.VkEscape ||
                                         (info.vkCode == TrayWin32Interop.VkTab && altDown);
                    if (shouldDismiss)
                    {
                        DispatcherQueue?.TryEnqueue(HideMenu);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "Exception inside WH_KEYBOARD_LL hook callback.", ex);
        }

        try
        {
            return TrayWin32Interop.CallNextHookEx(_keyboardHookHandle, nCode, wParam, lParam);
        }
        catch
        {
            return nint.Zero;
        }
    }

    private enum HookHitRegion
    {
        Outside,
        InWindow,
        BridgeOnly
    }

    private bool IsPointInsideSubmenuOrBridge(TrayWin32Interop.POINT pt, out bool inMain, out bool inSub, out bool inBridge)
    {
        inMain = false;
        inSub = false;
        inBridge = false;

        if (_hwnd == nint.Zero || !TrayWin32Interop.GetWindowRect(_hwnd, out var mainRect))
        {
            return false;
        }

        inMain = TrayWin32Interop.PtInRect(mainRect, pt);
        TrayWin32Interop.RECT subRect = default;
        bool hasSub = _submenuWindow.IsVisible &&
                      _submenuWindow.Hwnd != nint.Zero &&
                      TrayWin32Interop.GetWindowRect(_submenuWindow.Hwnd, out subRect);
        inSub = hasSub && TrayWin32Interop.PtInRect(subRect, pt);

        if (hasSub)
        {
            inBridge =
                pt.X >= Math.Min(mainRect.Right, subRect.Left) - 2 &&
                pt.X <= Math.Max(mainRect.Right, subRect.Left) + 2 &&
                pt.Y >= Math.Min(mainRect.Top, subRect.Top) &&
                pt.Y <= Math.Max(mainRect.Bottom, subRect.Bottom);
        }

        return inMain || inSub || inBridge;
    }

    private HookHitRegion ClassifyHookPoint(TrayWin32Interop.POINT pt)
    {
        _ = IsPointInsideSubmenuOrBridge(pt, out bool inMain, out bool inSub, out bool inBridge);

        if (inMain || inSub)
        {
            return HookHitRegion.InWindow;
        }

        if (inBridge)
        {
            return HookHitRegion.BridgeOnly;
        }

        return HookHitRegion.Outside;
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

                // Keep TrayMenuWindow open & topmost across passive shell/auto-hide-taskbar deactivation.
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
            AegisClientLogger.Warn("TrayMenu", "Exception inside TrayMenuWindow SubclassWndProc.", ex);
        }

        nint prev = _prevWndProc;
        return prev != nint.Zero
            ? TrayWin32Interop.CallWindowProcW(prev, hWnd, msg, wParam, lParam)
            : TrayWin32Interop.DefWindowProcW(hWnd, msg, wParam, lParam);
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

    private void OnRootPreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape)
        {
            e.Handled = true;
            HideMenu();
        }
    }

    private void OnOpenAppClick(object sender, RoutedEventArgs e)
    {
        HideMenu();
        _onOpenApp();
    }

    private void OnProjectsToggleClick(object sender, RoutedEventArgs e)
    {
        StopHoverTimers();
        ToggleSubmenu(TraySubmenuKind.Projects);
    }

    private void OnPolicyToggleClick(object sender, RoutedEventArgs e)
    {
        StopHoverTimers();
        ToggleSubmenu(TraySubmenuKind.Policy);
    }

    private void OnOpenSettingsClick(object sender, RoutedEventArgs e)
    {
        HideMenu();
        _onOpenSettings();
    }

    private async void OnExitAppClick(object sender, RoutedEventArgs e)
    {
        HideMenu();
        await _onExitApp().ConfigureAwait(true);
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
