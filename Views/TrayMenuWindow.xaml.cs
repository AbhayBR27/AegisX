using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.Graphics;
using Windows.System;
using Windows.UI;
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
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpFrameChanged = 0x0020;

    private const uint WmActivate = 0x0006;
    private const uint WmKillFocus = 0x0008;
    private const uint MonitorDefaultToNearest = 0x00000002;

    private const int DwmUseImmersiveDarkModeAttr = 20;
    private const int DwmWindowCornerPreferenceAttr = 33;
    private const int DwmWindowCornerRound = 2;

    private delegate nint WndProcDelegate(nint hWnd, uint msg, nuint wParam, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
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
    private readonly Func<Task> _onCycleCliMode;
    private readonly Func<Task> _onExitApp;

    private WndProcDelegate? _subclassProc;
    private nint _prevWndProc;
    private nint _hwnd;

    private bool _daemonConnected;
    private CliExecutionMode _cliMode = CliExecutionMode.Allow;
    private ElementTheme _currentTheme = ElementTheme.Light;
    private bool _suppressDeactivate;
    private bool _disposed;

    public TrayMenuWindow(
        Action onOpenApp,
        Action onOpenSettings,
        Func<Task> onCycleCliMode,
        Func<Task> onExitApp)
    {
        _onOpenApp = onOpenApp ?? throw new ArgumentNullException(nameof(onOpenApp));
        _onOpenSettings = onOpenSettings ?? throw new ArgumentNullException(nameof(onOpenSettings));
        _onCycleCliMode = onCycleCliMode ?? throw new ArgumentNullException(nameof(onCycleCliMode));
        _onExitApp = onExitApp ?? throw new ArgumentNullException(nameof(onExitApp));

        InitializeComponent();
        ConfigureBorderlessChrome();
        AttachSubclassHook();

        Activated += OnWindowActivated;
        Closed += (_, _) => UnhookSubclass();
    }

    public void Prewarm(ElementTheme theme, bool daemonConnected, CliExecutionMode cliMode)
    {
        if (_disposed)
        {
            return;
        }

        UpdateLiveState(daemonConnected, cliMode);
        ApplyTheme(theme);
        AppWindow.MoveAndResize(new RectInt32(-32000, -32000, 268, 210));
        AppWindow.Hide();
    }

    public void ShowAtCursor(ElementTheme theme, bool daemonConnected, CliExecutionMode cliMode)
    {
        if (_disposed)
        {
            return;
        }

        UpdateLiveState(daemonConnected, cliMode);
        ApplyTheme(theme);

        if (!GetCursorPos(out var cursor))
        {
            cursor = new POINT { X = 0, Y = 0 };
        }

        PositionNearCursor(cursor);

        _suppressDeactivate = true;
        try
        {
            AppWindow.Show();
            Activate();
            if (_hwnd != nint.Zero)
            {
                _ = SetForegroundWindow(_hwnd);
            }
        }
        finally
        {
            _suppressDeactivate = false;
        }
    }

    public void HideMenu()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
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
            int darkValue = isDark ? 1 : 0;
            _ = DwmSetWindowAttribute(_hwnd, DwmUseImmersiveDarkModeAttr, ref darkValue, sizeof(int));
        }

        UpdateGlassSurfaceAndBackdrop(App.IsTransparencyEnabled, isDark, theme);
        UpdateLiveState(_daemonConnected, _cliMode);
    }

    private void UpdateGlassSurfaceAndBackdrop(bool transparencyEnabled, bool isDark, ElementTheme theme)
    {
        if (transparencyEnabled)
        {
            SystemBackdrop ??= App.CreateStandardAcrylicBackdrop();

            // Standard Windows translucent acrylic card (~70% alpha) with crisp border & high legibility.
            MenuCardBorder.Background = new SolidColorBrush(
                isDark
                    ? Color.FromArgb(0xB3, 36, 43, 37)
                    : Color.FromArgb(0xB3, 255, 255, 255));
        }
        else
        {
            if (SystemBackdrop is not null)
            {
                SystemBackdrop = null;
            }

            MenuCardBorder.Background = App.GetThemeBrush("SurfaceContainerBrush");
        }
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
            _ = SetWindowPos(_hwnd, nint.Zero, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoZOrder | SwpFrameChanged);

            int roundPref = DwmWindowCornerRound;
            _ = DwmSetWindowAttribute(_hwnd, DwmWindowCornerPreferenceAttr, ref roundPref, sizeof(int));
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
        MenuCardBorder.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));

        double logicalW = MenuCardBorder.DesiredSize.Width > 0 ? MenuCardBorder.DesiredSize.Width : 268;
        double logicalH = MenuCardBorder.DesiredSize.Height > 0 ? MenuCardBorder.DesiredSize.Height : 210;

        int pixelW = Math.Max(220, (int)Math.Ceiling(logicalW * scale));
        int pixelH = Math.Max(150, (int)Math.Ceiling(logicalH * scale));

        RECT workArea = GetMonitorWorkArea(cursor);
        int margin = (int)Math.Ceiling(8 * scale);

        int x = cursor.X - (pixelW / 2);
        int y = cursor.Y - pixelH - margin;
        if (y < workArea.Top + margin)
        {
            y = cursor.Y + margin;
        }

        int maxX = Math.Max(workArea.Left + margin, workArea.Right - pixelW - margin);
        int maxY = Math.Max(workArea.Top + margin, workArea.Bottom - pixelH - margin);
        x = Math.Clamp(x, workArea.Left + margin, maxX);
        y = Math.Clamp(y, workArea.Top + margin, maxY);

        AppWindow.MoveAndResize(new RectInt32(x, y, pixelW, pixelH));
    }

    private static RECT GetMonitorWorkArea(POINT cursor)
    {
        nint monitor = MonitorFromPoint(cursor, MonitorDefaultToNearest);
        if (monitor != nint.Zero)
        {
            var mi = new MONITORINFO { cbSize = (uint)Marshal.SizeOf<MONITORINFO>() };
            if (GetMonitorInfoW(monitor, ref mi))
            {
                return mi.rcWork;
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

    private nint SubclassWndProc(nint hWnd, uint msg, nuint wParam, nint lParam)
    {
        if (!_suppressDeactivate &&
            ((msg == WmActivate && (wParam & 0xFFFF) == 0) || msg == WmKillFocus))
        {
            DispatcherQueue?.TryEnqueue(HideMenu);
        }

        return _prevWndProc != nint.Zero
            ? CallWindowProcW(_prevWndProc, hWnd, msg, wParam, lParam)
            : DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (!_suppressDeactivate && args.WindowActivationState == WindowActivationState.Deactivated)
        {
            HideMenu();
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

    private async void OnCycleCliGuardClick(object sender, RoutedEventArgs e)
    {
        HideMenu();
        await _onCycleCliMode().ConfigureAwait(true);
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

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(nint hWnd);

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
