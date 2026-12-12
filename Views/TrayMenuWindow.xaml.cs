using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Services;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.Graphics;
using Windows.System;
using WinRT.Interop;

namespace AegisX.Views;

public sealed partial class TrayMenuWindow : Window
{
    private const int GwlExStyle = -20;
    private const int GwlpWndProc = -4;
    private const nint WsExToolWindow = 0x00000080;
    private const nint WsExAppWindow = 0x00040000;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;
    private const uint SwpShowWindow = 0x0040;
    private static readonly nint HwndTopMost = -1;
    private const long OpeningDeactivateGraceMs = 150;

    private const uint WmActivate = 0x0006;
    private const uint WmMouseActivate = 0x0021;
    private static readonly nint MaNoActivate = 3;
    private const int WhKeyboardLl = 13;
    private const int WhMouseLl = 14;
    private const uint WmKeyDown = 0x0100;
    private const uint WmSysKeyDown = 0x0104;
    private const uint WmLButtonDown = 0x0201;
    private const uint WmRButtonDown = 0x0204;
    private const uint WmMButtonDown = 0x0207;
    private const uint WmXButtonDown = 0x020B;
    private const uint VkTab = 0x09;
    private const uint VkEscape = 0x1B;
    private const uint VkLWin = 0x5B;
    private const uint VkRWin = 0x5C;
    private const uint LlkHfAltDown = 0x20;
    private const uint MonitorDefaultToNearest = 0x00000002;

    private const int DwmUseImmersiveDarkModeAttr = 20;
    private const int DwmWindowCornerPreferenceAttr = 33;
    private const int DwmBorderColorAttr = 34;
    private const int DwmWindowCornerRound = 2;
    private const int DwmColorDefault = unchecked((int)0xFFFFFFFF);

    private delegate nint WndProcDelegate(nint hWnd, uint msg, nuint wParam, nint lParam);
    private delegate nint LowLevelHookProc(int nCode, nuint wParam, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSLLHOOKSTRUCT
    {
        public POINT pt;
        public uint mouseData;
        public uint flags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KBDLLHOOKSTRUCT
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MONITORINFO
    {
        public uint cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    private readonly Action _onOpenApp;
    private readonly Action _onOpenSettings;
    private readonly Func<CliExecutionMode, Task> _onSetCliMode;
    private readonly Func<Task> _onExitApp;

    private WndProcDelegate? _subclassProc;
    private nint _prevWndProc;
    private LowLevelHookProc? _mouseHookProc;
    private nint _mouseHookHandle;
    private LowLevelHookProc? _keyboardHookProc;
    private nint _keyboardHookHandle;
    private nint _hwnd;

    private bool _daemonConnected;
    private CliExecutionMode _cliMode = CliExecutionMode.Allow;
    private ElementTheme _currentTheme = ElementTheme.Light;
    private long _suppressDeactivateUntilTick;
    private POINT _lastCursor;
    private bool _isPolicyDropdownExpanded;
    private bool _disposed;

    public bool IsDisposed => _disposed;

    private bool IsWithinDeactivateGrace => Environment.TickCount64 < _suppressDeactivateUntilTick;

    public TrayMenuWindow(
        Action onOpenApp,
        Action onOpenSettings,
        Func<CliExecutionMode, Task> onSetCliMode,
        Func<Task> onExitApp)
    {
        _onOpenApp = onOpenApp ?? throw new ArgumentNullException(nameof(onOpenApp));
        _onOpenSettings = onOpenSettings ?? throw new ArgumentNullException(nameof(onOpenSettings));
        _onSetCliMode = onSetCliMode ?? throw new ArgumentNullException(nameof(onSetCliMode));
        _onExitApp = onExitApp ?? throw new ArgumentNullException(nameof(onExitApp));

        InitializeComponent();
        ConfigureBorderlessChrome();
        AttachSubclassHook();

        AppWindow.Closing += OnAppWindowClosing;
        Activated += OnWindowActivated;
        Closed += (_, _) =>
        {
            _disposed = true;
            AppWindow.Closing -= OnAppWindowClosing;
            Activated -= OnWindowActivated;
            UnhookInputHooks();
            UnhookSubclass();
        };
    }

    public void Prewarm(ElementTheme theme, bool daemonConnected, CliExecutionMode cliMode)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            UpdateLiveState(daemonConnected, cliMode);
            ApplyTheme(theme);
            RootContainer.UpdateLayout();
            AppWindow.MoveAndResize(new RectInt32(-32000, -32000, 288, 220));
            AppWindow.Hide();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "TrayMenuWindow prewarm encountered a non-fatal error.", ex);
        }
    }

    public void ShowAtCursor(ElementTheme theme, bool daemonConnected, CliExecutionMode cliMode)
    {
        if (_disposed)
        {
            return;
        }

        _suppressDeactivateUntilTick = Environment.TickCount64 + OpeningDeactivateGraceMs;

        try
        {
            SetPolicyDropdownExpanded(false);
            UpdateLiveState(daemonConnected, cliMode);
            ApplyTheme(theme);

            if (!GetCursorPos(out var cursor))
            {
                cursor = new POINT { X = 0, Y = 0 };
            }

            _lastCursor = cursor;
            PositionNearCursor(cursor);

            // Show without activating or calling SetForegroundWindow so Explorer keeps the system tray
            // (and overflow flyout) open until the user clicks elsewhere.
            AppWindow.Show(false);
            if (_hwnd != nint.Zero)
            {
                _ = SetWindowPos(_hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate | SwpShowWindow);
            }

            _suppressDeactivateUntilTick = Environment.TickCount64 + OpeningDeactivateGraceMs;
            InstallInputHooks();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "Failed to show WinUI 3 tray menu.", ex);
        }
    }

    public void HideMenu()
    {
        UnhookInputHooks();

        if (_disposed)
        {
            return;
        }

        SetPolicyDropdownExpanded(false);

        try
        {
            AppWindow.Hide();
        }
        catch
        {
        }
    }

    private void SetPolicyDropdownExpanded(bool expanded)
    {
        _isPolicyDropdownExpanded = expanded;
        CliModeOptionsPanel.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        CliModeChevron.Glyph = expanded ? "\uE70E" : "\uE70D";
    }

    public void DestroyForShutdown()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        HideMenu();
        UnhookInputHooks();
        UnhookSubclass();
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

        _currentTheme = theme;
        RootContainer.RequestedTheme = theme;

        bool isDark = App.IsEffectivelyDark(theme);
        if (_hwnd != nint.Zero)
        {
            try
            {
                int darkValue = isDark ? 1 : 0;
                _ = DwmSetWindowAttribute(_hwnd, DwmUseImmersiveDarkModeAttr, ref darkValue, sizeof(int));
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("TrayMenu", "DwmSetWindowAttribute(DarkMode) failed.", ex);
            }
        }

        if (SystemBackdrop is not null)
        {
            SystemBackdrop = null;
        }

        MenuCardBorder.Background = App.GetThemeBrush("SurfaceContainerBrush");
        UpdateLiveState(_daemonConnected, _cliMode);
    }

    public void UpdateLiveState(bool daemonConnected, CliExecutionMode cliMode)
    {
        _daemonConnected = daemonConnected;
        _cliMode = cliMode;

        string modeLabel = cliMode switch
        {
            CliExecutionMode.AskUser => "Ask User",
            CliExecutionMode.Block => "Block",
            _ => "Allow"
        };

        StatusDetailText.Text = daemonConnected
            ? $"Daemon Connected · CLI: {modeLabel}"
            : "Daemon Offline · Reconnecting";

        StatusBadge.Background = App.GetThemeBrush(daemonConnected ? "AllowedContainerBrush" : "BlockedContainerBrush");
        StatusBadgeText.Foreground = App.GetThemeBrush(daemonConnected ? "OnAllowedContainerBrush" : "OnBlockedContainerBrush");
        StatusBadgeText.Text = daemonConnected ? "Running" : "Offline";

        CliModeBadgeText.Text = modeLabel;
        PolicyAllowCheck.Visibility = cliMode == CliExecutionMode.Allow ? Visibility.Visible : Visibility.Collapsed;
        PolicyAskUserCheck.Visibility = cliMode == CliExecutionMode.AskUser ? Visibility.Visible : Visibility.Collapsed;
        PolicyBlockCheck.Visibility = cliMode == CliExecutionMode.Block ? Visibility.Visible : Visibility.Collapsed;

        switch (cliMode)
        {
            case CliExecutionMode.AskUser:
                CliModeBadge.Background = App.GetThemeBrush("AskContainerBrush");
                CliModeBadgeText.Foreground = App.GetThemeBrush("OnAskContainerBrush");
                break;
            case CliExecutionMode.Block:
                CliModeBadge.Background = App.GetThemeBrush("BlockedContainerBrush");
                CliModeBadgeText.Foreground = App.GetThemeBrush("OnBlockedContainerBrush");
                break;
            default:
                CliModeBadge.Background = App.GetThemeBrush("AllowedContainerBrush");
                CliModeBadgeText.Foreground = App.GetThemeBrush("OnAllowedContainerBrush");
                break;
        }
    }

    private void ConfigureBorderlessChrome()
    {
        _hwnd = WindowNative.GetWindowHandle(this);
        AppWindow.IsShownInSwitchers = false;

        if (AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.IsAlwaysOnTop = true;
            presenter.SetBorderAndTitleBar(hasBorder: false, hasTitleBar: false);
        }

        if (_hwnd != nint.Zero)
        {
            nint exStyle = GetWindowLongPtrW(_hwnd, GwlExStyle);
            exStyle = (exStyle & ~WsExAppWindow) | WsExToolWindow;
            _ = SetWindowLongPtrW(_hwnd, GwlExStyle, exStyle);
            _ = SetWindowPos(_hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpFrameChanged);

            bool hardwareRounded = false;
            try
            {
                int roundPref = DwmWindowCornerRound;
                int hr = DwmSetWindowAttribute(_hwnd, DwmWindowCornerPreferenceAttr, ref roundPref, sizeof(int));
                hardwareRounded = hr == 0;
                if (hardwareRounded)
                {
                    int defaultBorder = DwmColorDefault;
                    _ = DwmSetWindowAttribute(_hwnd, DwmBorderColorAttr, ref defaultBorder, sizeof(int));
                }
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("TrayMenu", "DwmSetWindowAttribute(WindowCorner) unsupported; using Windows 10 border fallback.", ex);
            }

            // Avoid mismatched corner slivers & double outlines when Windows 11 DWM supplies hardware rounding + border.
            MenuCardBorder.CornerRadius = new CornerRadius(0);
            MenuCardBorder.BorderThickness = hardwareRounded ? new Thickness(0) : new Thickness(1);
        }
    }

    private void PositionNearCursor(POINT cursor)
    {
        uint dpi = _hwnd != nint.Zero ? GetDpiForWindow(_hwnd) : 96;
        if (dpi == 0)
        {
            dpi = 96;
        }

        double scale = dpi / 96.0;
        RootContainer.UpdateLayout();
        MenuCardBorder.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));

        double measuredW = MenuCardBorder.DesiredSize.Width;
        double measuredH = MenuCardBorder.DesiredSize.Height;
        double logicalW = double.IsFinite(measuredW) && measuredW >= 288 ? measuredW : 288;
        double logicalH = double.IsFinite(measuredH) && measuredH >= 180 ? measuredH : 220;

        int pixelW = Math.Max(288, (int)Math.Ceiling(logicalW * scale));
        int pixelH = Math.Max(180, (int)Math.Ceiling(logicalH * scale));

        RECT monitorRect = GetMonitorBounds(cursor);
        int margin = (int)Math.Ceiling(10 * scale);

        int x = cursor.X - (pixelW / 2);
        int y = cursor.Y - pixelH - margin;
        if (y < monitorRect.Top + margin)
        {
            y = cursor.Y + margin;
        }

        int minX = monitorRect.Left + margin;
        int minY = monitorRect.Top + margin;
        int maxX = Math.Max(minX, monitorRect.Right - pixelW - margin);
        int maxY = Math.Max(minY, monitorRect.Bottom - pixelH - margin);
        x = Math.Clamp(x, minX, maxX);
        y = Math.Clamp(y, minY, maxY);

        AppWindow.MoveAndResize(new RectInt32(x, y, pixelW, pixelH));
        if (_hwnd != nint.Zero)
        {
            _ = SetWindowPos(_hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate);
        }
    }

    private static RECT GetMonitorBounds(POINT cursor)
    {
        nint monitor = MonitorFromPoint(cursor, MonitorDefaultToNearest);
        if (monitor != nint.Zero)
        {
            var mi = new MONITORINFO { cbSize = (uint)Marshal.SizeOf<MONITORINFO>() };
            if (GetMonitorInfoW(monitor, ref mi))
            {
                // Keep bottom/edge clearance even when auto-hide taskbar collapses rcWork == rcMonitor.
                return new RECT
                {
                    Left = Math.Max(mi.rcMonitor.Left, mi.rcWork.Left),
                    Top = Math.Max(mi.rcMonitor.Top, mi.rcWork.Top),
                    Right = Math.Min(mi.rcMonitor.Right, mi.rcWork.Right),
                    Bottom = Math.Min(mi.rcMonitor.Bottom, mi.rcWork.Bottom)
                };
            }
        }

        return new RECT { Left = 0, Top = 0, Right = 1920, Bottom = 1040 };
    }

    private void AttachSubclassHook()
    {
        if (_hwnd == nint.Zero || _subclassProc is not null)
        {
            return;
        }

        _subclassProc = SubclassWndProc;
        _prevWndProc = SetWindowLongPtrW(_hwnd, GwlpWndProc, Marshal.GetFunctionPointerForDelegate(_subclassProc));
    }

    private void UnhookSubclass()
    {
        if (_hwnd != nint.Zero && _prevWndProc != nint.Zero)
        {
            _ = SetWindowLongPtrW(_hwnd, GwlpWndProc, _prevWndProc);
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

        nint moduleHandle = GetModuleHandleW(null);

        if (_mouseHookHandle == nint.Zero)
        {
            _mouseHookProc = MouseHookCallback;
            _mouseHookHandle = SetWindowsHookExW(
                WhMouseLl,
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
            _keyboardHookHandle = SetWindowsHookExW(
                WhKeyboardLl,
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
            _ = UnhookWindowsHookEx(mouseHandle);
        }
        _mouseHookProc = null;

        nint keyboardHandle = _keyboardHookHandle;
        _keyboardHookHandle = nint.Zero;
        if (keyboardHandle != nint.Zero)
        {
            _ = UnhookWindowsHookEx(keyboardHandle);
        }
        _keyboardHookProc = null;
    }

    private nint MouseHookCallback(int nCode, nuint wParam, nint lParam)
    {
        if (nCode >= 0 && !_disposed && AppWindow?.IsVisible == true && !IsWithinDeactivateGrace)
        {
            uint mouseMsg = unchecked((uint)wParam);
            if (mouseMsg is WmLButtonDown or WmRButtonDown or WmMButtonDown or WmXButtonDown)
            {
                var info = Marshal.PtrToStructure<MSLLHOOKSTRUCT>(lParam);
                if (_hwnd != nint.Zero && GetWindowRect(_hwnd, out var rect))
                {
                    bool inside = info.pt.X >= rect.Left &&
                                  info.pt.X <= rect.Right &&
                                  info.pt.Y >= rect.Top &&
                                  info.pt.Y <= rect.Bottom;
                    if (!inside)
                    {
                        DispatcherQueue?.TryEnqueue(HideMenu);
                    }
                }
            }
        }

        return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
    }

    private nint KeyboardHookCallback(int nCode, nuint wParam, nint lParam)
    {
        if (nCode >= 0 && !_disposed && AppWindow?.IsVisible == true)
        {
            uint keyMsg = unchecked((uint)wParam);
            if (keyMsg is WmKeyDown or WmSysKeyDown)
            {
                var info = Marshal.PtrToStructure<KBDLLHOOKSTRUCT>(lParam);
                bool altDown = (info.flags & LlkHfAltDown) != 0;
                bool shouldDismiss = info.vkCode is VkEscape or VkLWin or VkRWin ||
                                     (info.vkCode == VkTab && altDown);
                if (shouldDismiss)
                {
                    DispatcherQueue?.TryEnqueue(HideMenu);
                }
            }
        }

        return CallNextHookEx(_keyboardHookHandle, nCode, wParam, lParam);
    }

    private bool IsCursorOverInteractiveButton(nint hWnd)
    {
        try
        {
            if (hWnd == nint.Zero || RootContainer.XamlRoot is null)
            {
                return false;
            }

            if (!GetCursorPos(out var pt) || !ScreenToClient(hWnd, ref pt))
            {
                return false;
            }

            uint dpi = GetDpiForWindow(hWnd);
            double scale = (dpi == 0 ? 96 : dpi) / 96.0;
            var dipPoint = new Point(pt.X / scale, pt.Y / scale);

            var hits = VisualTreeHelper.FindElementsInHostCoordinates(dipPoint, RootContainer, includeAllElements: false);
            foreach (var element in hits)
            {
                DependencyObject? current = element;
                while (current is not null)
                {
                    if (current is ButtonBase)
                    {
                        return true;
                    }

                    if (ReferenceEquals(current, RootContainer))
                    {
                        break;
                    }

                    current = VisualTreeHelper.GetParent(current);
                }
            }
        }
        catch
        {
        }

        return false;
    }

    private nint SubclassWndProc(nint hWnd, uint msg, nuint wParam, nint lParam)
    {
        // Clicking empty/free space inside TrayMenuWindow returns MA_NOACTIVATE so Windows
        // keeps the system tray open, while clicking any menu button/option behaves normally.
        if (msg == WmMouseActivate && !IsCursorOverInteractiveButton(hWnd))
        {
            return MaNoActivate;
        }

        // Keep TrayMenuWindow open & topmost across passive shell/auto-hide-taskbar deactivation;
        // dismissal occurs only on explicit user input (outside click, Escape, Win/Alt+Tab, or menu action).
        if (msg == WmActivate && (wParam & 0xFFFF) == 0 && !_disposed && AppWindow?.IsVisible == true)
        {
            _ = SetWindowPos(hWnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate);
        }

        return _prevWndProc != nint.Zero
            ? CallWindowProcW(_prevWndProc, hWnd, msg, wParam, lParam)
            : DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated &&
            !_disposed &&
            AppWindow?.IsVisible == true &&
            _hwnd != nint.Zero)
        {
            _ = SetWindowPos(_hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate);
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

    private void OnToggleCliGuardDropdownClick(object sender, RoutedEventArgs e)
    {
        SetPolicyDropdownExpanded(!_isPolicyDropdownExpanded);
        PositionNearCursor(_lastCursor);
    }

    private async void OnSelectCliModeClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag } ||
            !Enum.TryParse<CliExecutionMode>(tag, ignoreCase: true, out var targetMode))
        {
            return;
        }

        SetPolicyDropdownExpanded(false);
        HideMenu();
        await _onSetCliMode(targetMode).ConfigureAwait(true);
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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern nint GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint SetWindowsHookExW(int idHook, nint lpfn, nint hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(nint hhk);

    [DllImport("user32.dll")]
    private static extern nint CallNextHookEx(nint hhk, int nCode, nuint wParam, nint lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ScreenToClient(nint hWnd, ref POINT lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowRect(nint hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    private static extern nint MonitorFromPoint(POINT pt, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetMonitorInfoW(nint hMonitor, ref MONITORINFO lpmi);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(nint hwnd);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    private static extern nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(
        nint hWnd,
        nint hWndInsertAfter,
        int X,
        int Y,
        int cx,
        int cy,
        uint uFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint CallWindowProcW(nint lpPrevWndFunc, nint hWnd, uint Msg, nuint wParam, nint lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint DefWindowProcW(nint hWnd, uint Msg, nuint wParam, nint lParam);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(
        nint hwnd,
        int dwAttribute,
        ref int pvAttribute,
        int cbAttribute);
}
