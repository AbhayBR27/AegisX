using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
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
using WinRT.Interop;

namespace AegisX.Views;

/// <summary>
/// Lightweight desktop confirmation popup displayed outside the main app window when
/// disabling a child folder's guard from the system tray <c>Projects</c> submenu while
/// one or more parent folder guards are active.
/// </summary>
public sealed partial class TrayParentGuardPopupWindow : Window
{
    private const int WidthDip = 276;
    private const int EdgeMarginDip = 12;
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

    private readonly TaskCompletionSource<bool> _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TrayWin32Interop.WndProcDelegate? _subclassProc;
    private nint _prevWndProc;
    private nint _hwnd;
    private bool _isDarkMode;
    private bool _closed;
    private EventHandler<object>? _uncloakRenderingHandler;

    private TrayParentGuardPopupWindow(
        ProjectWorkspace workspace,
        IReadOnlyList<WorkspaceAncestorRef> ancestors,
        ElementTheme theme)
    {
        InitializeComponent();

        var parentChain = string.Join(" -> ", ancestors.Select(a => a.Name));
        MessageTextBlock.Text =
            $"'{workspace.Name}' needs '{parentChain}' guard turned off too.";

        _hwnd = WindowNative.GetWindowHandle(this);
        ConfigureToolChrome();
        AttachSubclassHook();
        StripNonClientStylesOnce();
        SetCloak(true);
        ApplyTheme(theme);

        AppWindow.Closing += OnAppWindowClosing;
        Closed += (_, _) =>
        {
            _closed = true;
            DetachPendingUncloak();
            AppWindow.Closing -= OnAppWindowClosing;
            UnhookSubclass();
            _tcs.TrySetResult(false);
        };
    }

    public static async Task<bool> ShowConfirmAsync(
        ProjectWorkspace workspace,
        IReadOnlyList<WorkspaceAncestorRef> ancestors,
        ElementTheme theme,
        Action<TrayParentGuardPopupWindow?>? registerActive = null)
    {
        var popup = new TrayParentGuardPopupWindow(workspace, ancestors, theme);
        registerActive?.Invoke(popup);
        try
        {
            popup.ShowNearTrayArea();
            return await popup._tcs.Task.ConfigureAwait(true);
        }
        finally
        {
            registerActive?.Invoke(null);
            popup.SafeClose();
        }
    }

    public void CloseFromShutdown()
    {
        _tcs.TrySetResult(false);
        SafeClose();
    }

    private void ShowNearTrayArea()
    {
        try
        {
            if (!TrayWin32Interop.GetCursorPos(out var cursor))
            {
                cursor = new TrayWin32Interop.POINT { X = 1920, Y = 1040 };
            }

            TrayWin32Interop.GetMonitorBounds(cursor, out var monitor, out var work);

            // Realize XAML visual tree on the target monitor while cloaked so DesiredSize and DPI scale are exact.
            SetCloak(true);
            AppWindow.MoveAndResize(new RectInt32(work.Left, work.Top, WidthDip, 120));
            AppWindow.Show(false);

            double scale = PopupRootHost.XamlRoot?.RasterizationScale is { } rootScale && rootScale > 0
                ? rootScale
                : TrayWin32Interop.GetDpiScale(_hwnd);

            PopupRootHost.UpdateLayout();
            PopupCardBorder.Measure(new Size(WidthDip, double.PositiveInfinity));
            double measuredH = PopupCardBorder.DesiredSize.Height;
            double logicalH = double.IsFinite(measuredH) && measuredH > 0 ? measuredH : 112.0;

            int wPx = (int)Math.Ceiling(WidthDip * scale);
            int hPx = Math.Max((int)Math.Ceiling(logicalH * scale), 96);
            int marginPx = (int)Math.Ceiling(EdgeMarginDip * scale);

            int effLeft = work.Left;
            int effTop = work.Top;
            int effRight = work.Right;
            int effBottom = work.Bottom;

            bool hasTaskbar = TrayWin32Interop.TryGetTaskbarInfo(out uint dock, out var taskbarRect, out _);
            bool taskbarOnMonitor = hasTaskbar &&
                                    taskbarRect.Right > monitor.Left &&
                                    taskbarRect.Left < monitor.Right &&
                                    taskbarRect.Bottom > monitor.Top &&
                                    taskbarRect.Top < monitor.Bottom;
            if (taskbarOnMonitor)
            {
                switch (dock)
                {
                    case TrayWin32Interop.TaskbarEdgeLeft:
                        effLeft = Math.Max(effLeft, taskbarRect.Right);
                        break;
                    case TrayWin32Interop.TaskbarEdgeTop:
                        effTop = Math.Max(effTop, taskbarRect.Bottom);
                        break;
                    case TrayWin32Interop.TaskbarEdgeRight:
                        effRight = Math.Min(effRight, taskbarRect.Left);
                        break;
                    default:
                        effBottom = Math.Min(effBottom, taskbarRect.Top);
                        break;
                }
            }

            int x = taskbarOnMonitor && dock == TrayWin32Interop.TaskbarEdgeLeft
                ? effLeft + marginPx
                : effRight - wPx - marginPx;
            int y = taskbarOnMonitor && dock == TrayWin32Interop.TaskbarEdgeTop
                ? effTop + marginPx
                : effBottom - hPx - marginPx;

            int minX = effLeft + marginPx;
            int minY = effTop + marginPx;
            int maxX = Math.Max(minX, effRight - wPx - marginPx);
            int maxY = Math.Max(minY, effBottom - hPx - marginPx);
            x = Math.Clamp(x, minX, maxX);
            y = Math.Clamp(y, minY, maxY);

            AppWindow.MoveAndResize(new RectInt32(x, y, wPx, hPx));
            if (_hwnd != nint.Zero)
            {
                _ = TrayWin32Interop.SetWindowPos(
                    _hwnd,
                    TrayWin32Interop.HwndTopMost,
                    x, y, wPx, hPx,
                    TrayWin32Interop.SwpNoActivate | TrayWin32Interop.SwpShowWindow);
            }

            ScheduleAtomicUncloak();
            Activate();
            BtnCancel.Focus(FocusState.Programmatic);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayPopup", "Failed showing TrayParentGuardPopupWindow.", ex);
            _tcs.TrySetResult(false);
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

    private void ScheduleAtomicUncloak()
    {
        DetachPendingUncloak();
        int renderTicks = 0;
        bool uncloaked = false;

        void TryUncloak()
        {
            if (uncloaked || _closed)
            {
                return;
            }

            uncloaked = true;
            DetachPendingUncloak();
            SetCloak(false);
        }

        _uncloakRenderingHandler = (_, _) =>
        {
            if (_closed)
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

    private void ApplyTheme(ElementTheme theme)
    {
        bool isDark = App.IsEffectivelyDark(theme);
        _isDarkMode = isDark;
        PopupRootHost.RequestedTheme = isDark ? ElementTheme.Dark : ElementTheme.Light;

        var surfaceBrush = ResolveThemeBrush(isDark, "SurfaceContainerBrush", isDark ? SurfaceColorDark : SurfaceColorLight);
        var outlineBrush = ResolveThemeBrush(isDark, "OutlineBrush", isDark ? OutlineColorDark : OutlineColorLight);
        PopupRootHost.Background = surfaceBrush;
        PopupCardBorder.Background = surfaceBrush;
        PopupCardBorder.BorderBrush = outlineBrush;

        bool hardwareRounded = false;
        if (_hwnd != nint.Zero)
        {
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
            catch
            {
            }
        }

        PopupCardBorder.CornerRadius = hardwareRounded ? new CornerRadius(8) : new CornerRadius(0);
        PopupCardBorder.BorderThickness = new Thickness(1);
    }

    private void ConfigureToolChrome()
    {
        try
        {
            AppWindow.IsShownInSwitchers = false;
            AppWindow.SetPresenter(AppWindowPresenterKind.Overlapped);
            if (AppWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.IsMaximizable = false;
                presenter.IsMinimizable = false;
                presenter.IsResizable = false;
                presenter.IsAlwaysOnTop = true;
                presenter.SetBorderAndTitleBar(false, false);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayPopup", "Failed configuring OverlappedPresenter for TrayParentGuardPopupWindow.", ex);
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
        exStyle |= TrayWin32Interop.WsExToolWindow;
        _ = TrayWin32Interop.SetWindowLongPtrW(_hwnd, TrayWin32Interop.GwlExStyle, exStyle);

        _ = TrayWin32Interop.SetWindowPos(
            _hwnd,
            nint.Zero,
            0, 0, 0, 0,
            TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | SwpNoZOrder | TrayWin32Interop.SwpNoActivate | TrayWin32Interop.SwpFrameChanged);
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
            if (!_closed)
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
            }
        }
        catch
        {
        }

        nint prev = _prevWndProc;
        return prev != nint.Zero
            ? TrayWin32Interop.CallWindowProcW(prev, hWnd, msg, wParam, lParam)
            : TrayWin32Interop.DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private void PaintBackgroundForErase(nint hWnd, nint hdc)
    {
        if (hdc == nint.Zero || !GetClientRect(hWnd, out var rc))
        {
            return;
        }

        uint colorRef = _isDarkMode ? SurfaceColorRefDark : SurfaceColorRefLight;
        nint brush = CreateSolidBrush(colorRef);
        if (brush == nint.Zero)
        {
            return;
        }

        try
        {
            _ = FillRect(hdc, ref rc, brush);
        }
        finally
        {
            _ = DeleteObject(brush);
        }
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

    private void OnConfirmClick(object sender, RoutedEventArgs e)
    {
        _tcs.TrySetResult(true);
        SafeClose();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        _tcs.TrySetResult(false);
        SafeClose();
    }

    private void OnRootPreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape)
        {
            e.Handled = true;
            _tcs.TrySetResult(false);
            SafeClose();
        }
        else if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            _tcs.TrySetResult(true);
            SafeClose();
        }
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        _tcs.TrySetResult(false);
    }

    private void SafeClose()
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        try
        {
            Close();
        }
        catch
        {
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetClientRect(nint hWnd, out TrayWin32Interop.RECT lpRect);

    [DllImport("user32.dll")]
    private static extern int FillRect(nint hdc, [In] ref TrayWin32Interop.RECT lprc, nint hbr);

    [DllImport("gdi32.dll")]
    private static extern nint CreateSolidBrush(uint crColor);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(nint hObject);
}
