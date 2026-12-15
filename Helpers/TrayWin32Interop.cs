using System;
using System.Runtime.InteropServices;
using AegisX.Services;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WinRT.Interop;

namespace AegisX.Helpers;

/// <summary>
/// Shared Win32, DWM, taskbar, and hit-test helpers for borderless WinUI 3 tray menu windows.
/// </summary>
internal static class TrayWin32Interop
{
    public const int GwlExStyle = -20;
    public const int GwlpWndProc = -4;
    public const nint WsExToolWindow = 0x00000080;
    public const nint WsExAppWindow = 0x00040000;
    public const nint WsExNoActivate = 0x08000000;

    public const uint SwpNoSize = 0x0001;
    public const uint SwpNoMove = 0x0002;
    public const uint SwpNoActivate = 0x0010;
    public const uint SwpFrameChanged = 0x0020;
    public const uint SwpShowWindow = 0x0040;
    public static readonly nint HwndTopMost = -1;

    public const uint WmActivate = 0x0006;
    public const uint WmMouseActivate = 0x0021;
    public static readonly nint MaNoActivate = 3;

    public const int WhKeyboardLl = 13;
    public const int WhMouseLl = 14;
    public const uint WmKeyDown = 0x0100;
    public const uint WmSysKeyDown = 0x0104;
    public const uint WmLButtonDown = 0x0201;
    public const uint WmLButtonUp = 0x0202;
    public const uint WmRButtonDown = 0x0204;
    public const uint WmRButtonUp = 0x0205;
    public const uint WmMButtonDown = 0x0207;
    public const uint WmMButtonUp = 0x0208;
    public const uint WmMouseWheel = 0x020A;
    public const uint WmXButtonDown = 0x020B;
    public const uint WmXButtonUp = 0x020C;

    public const uint VkTab = 0x09;
    public const uint VkEscape = 0x1B;
    public const uint VkLWin = 0x5B;
    public const uint VkRWin = 0x5C;
    public const uint LlkHfAltDown = 0x20;

    public const uint MonitorDefaultToNearest = 0x00000002;
    public const uint AbmGetState = 0x00000004;
    public const uint AbmGetTaskbarPos = 0x00000005;
    public const uint AbsAutoHide = 0x00000001;

    public const uint TaskbarEdgeLeft = 0;
    public const uint TaskbarEdgeTop = 1;
    public const uint TaskbarEdgeRight = 2;
    public const uint TaskbarEdgeBottom = 3;

    private const int DwmUseImmersiveDarkModeAttr = 20;
    private const int DwmWindowCornerPreferenceAttr = 33;
    private const int DwmBorderColorAttr = 34;
    private const int DwmWindowCornerRound = 2;
    private const int DwmBorderColorDark = 0x00384137;  // #374138 (COLORREF 0x00BBGGRR)
    private const int DwmBorderColorLight = 0x00D9E3DD; // #DDE3D9 (COLORREF 0x00BBGGRR)

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MSLLHOOKSTRUCT
    {
        public POINT pt;
        public uint mouseData;
        public uint flags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KBDLLHOOKSTRUCT
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct MONITORINFO
    {
        public uint cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct APPBARDATA
    {
        public uint cbSize;
        public nint hWnd;
        public uint uCallbackMessage;
        public uint uEdge;
        public RECT rc;
        public nint lParam;
    }

    public delegate nint WndProcDelegate(nint hWnd, uint msg, nuint wParam, nint lParam);
    public delegate nint LowLevelHookProc(int nCode, nuint wParam, nint lParam);

    public static void ConfigureBorderlessToolWindow(
        Window window,
        Border cardBorder,
        string logCategory,
        out nint hwnd,
        Border? secondaryBorder = null)
    {
        hwnd = WindowNative.GetWindowHandle(window);
        window.AppWindow.IsShownInSwitchers = false;

        if (window.AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.IsAlwaysOnTop = true;
            presenter.SetBorderAndTitleBar(hasBorder: false, hasTitleBar: false);
        }

        if (hwnd == nint.Zero)
        {
            return;
        }

        nint exStyle = GetWindowLongPtrW(hwnd, GwlExStyle);
        exStyle = (exStyle & ~WsExAppWindow) | WsExToolWindow | WsExNoActivate;
        _ = SetWindowLongPtrW(hwnd, GwlExStyle, exStyle);
        _ = SetWindowPos(hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate | SwpFrameChanged);

        bool isDark = App.IsEffectivelyDark(App.EffectiveTheme);
        ApplyDwmWindowAppearance(hwnd, isDark, cardBorder, secondaryBorder, logCategory);
    }

    public static void ApplyDwmWindowAppearance(
        nint hwnd,
        bool isDark,
        Border cardBorder,
        Border? secondaryBorder,
        string logCategory)
    {
        if (hwnd == nint.Zero)
        {
            return;
        }

        ApplyDwmDarkMode(hwnd, isDark, logCategory);

        bool hardwareRounded = false;
        try
        {
            int roundPref = DwmWindowCornerRound;
            int hr = DwmSetWindowAttribute(hwnd, DwmWindowCornerPreferenceAttr, ref roundPref, sizeof(int));
            hardwareRounded = hr == 0;
            if (hardwareRounded)
            {
                int borderColor = isDark ? DwmBorderColorDark : DwmBorderColorLight;
                _ = DwmSetWindowAttribute(hwnd, DwmBorderColorAttr, ref borderColor, sizeof(int));
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn(logCategory, "DwmSetWindowAttribute(WindowCorner/BorderColor) unsupported; using Windows 10 border fallback.", ex);
        }

        // Zero CornerRadius in both modes; let Windows 11 DWM supply rounded clip + 1px border (or 1px XAML border on Win10).
        var cornerRadius = new CornerRadius(0);
        var borderThickness = hardwareRounded ? new Thickness(0) : new Thickness(1);
        cardBorder.CornerRadius = cornerRadius;
        cardBorder.BorderThickness = borderThickness;
        if (secondaryBorder is not null)
        {
            secondaryBorder.CornerRadius = cornerRadius;
            secondaryBorder.BorderThickness = borderThickness;
        }
    }

    public static void ApplyDwmDarkMode(nint hwnd, bool isDark, string logCategory)
    {
        if (hwnd == nint.Zero)
        {
            return;
        }

        try
        {
            int darkValue = isDark ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, DwmUseImmersiveDarkModeAttr, ref darkValue, sizeof(int));
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn(logCategory, "DwmSetWindowAttribute(DarkMode) failed.", ex);
        }
    }

    public static double GetDpiScale(nint hwnd)
    {
        if (hwnd == nint.Zero)
        {
            return 1.0;
        }

        uint dpi = GetDpiForWindow(hwnd);
        return (dpi == 0 ? 96u : dpi) / 96.0;
    }

    public static void GetMonitorBounds(POINT pt, out RECT rcMonitor, out RECT rcWork)
    {
        nint monitor = MonitorFromPoint(pt, MonitorDefaultToNearest);
        if (monitor != nint.Zero)
        {
            var mi = new MONITORINFO { cbSize = (uint)Marshal.SizeOf<MONITORINFO>() };
            if (GetMonitorInfoW(monitor, ref mi))
            {
                rcMonitor = mi.rcMonitor;
                rcWork = mi.rcWork;
                return;
            }
        }

        rcMonitor = new RECT { Left = 0, Top = 0, Right = 1920, Bottom = 1080 };
        rcWork = new RECT { Left = 0, Top = 0, Right = 1920, Bottom = 1040 };
    }

    public static bool TryGetTaskbarInfo(out uint edge, out RECT taskbarRect, out bool isAutoHide)
    {
        edge = TaskbarEdgeBottom;
        taskbarRect = default;
        isAutoHide = false;

        try
        {
            var stateData = new APPBARDATA { cbSize = (uint)Marshal.SizeOf<APPBARDATA>() };
            nuint state = SHAppBarMessage(AbmGetState, ref stateData);
            isAutoHide = ((uint)state & AbsAutoHide) != 0;

            var posData = new APPBARDATA { cbSize = (uint)Marshal.SizeOf<APPBARDATA>() };
            if (SHAppBarMessage(AbmGetTaskbarPos, ref posData) != nuint.Zero)
            {
                edge = posData.uEdge;
                taskbarRect = posData.rc;
                return true;
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("TrayMenu", "SHAppBarMessage(ABM_GETTASKBARPOS) failed.", ex);
        }

        return false;
    }

    public static bool TryGetVisibleOverflowRect(out RECT overflowRect)
    {
        overflowRect = default;
        try
        {
            nint overflowHwnd = FindWindowW("NotifyIconOverflowWindow", null);
            if (overflowHwnd != nint.Zero &&
                IsWindowVisible(overflowHwnd) &&
                GetWindowRect(overflowHwnd, out overflowRect) &&
                overflowRect.Right > overflowRect.Left &&
                overflowRect.Bottom > overflowRect.Top)
            {
                return true;
            }
        }
        catch
        {
        }

        return false;
    }

    public static bool PtInRect(RECT rect, POINT pt, int pad = 0) =>
        pt.X >= rect.Left - pad &&
        pt.X <= rect.Right + pad &&
        pt.Y >= rect.Top - pad &&
        pt.Y <= rect.Bottom + pad;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern nint GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern nint SetWindowsHookExW(int idHook, nint lpfn, nint hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UnhookWindowsHookEx(nint hhk);

    [DllImport("user32.dll")]
    public static extern nint CallNextHookEx(nint hhk, int nCode, nuint wParam, nint lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetWindowRect(nint hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    private static extern nint MonitorFromPoint(POINT pt, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetMonitorInfoW(nint hMonitor, ref MONITORINFO lpmi);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(nint hwnd);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    public static extern nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    public static extern nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetWindowPos(
        nint hWnd,
        nint hWndInsertAfter,
        int X,
        int Y,
        int cx,
        int cy,
        uint uFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern nint CallWindowProcW(nint lpPrevWndFunc, nint hWnd, uint Msg, nuint wParam, nint lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern nint DefWindowProcW(nint hWnd, uint Msg, nuint wParam, nint lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint FindWindowW(string? lpClassName, string? lpWindowName);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("shell32.dll")]
    private static extern nuint SHAppBarMessage(uint dwMessage, ref APPBARDATA pData);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(
        nint hwnd,
        int dwAttribute,
        ref int pvAttribute,
        int cbAttribute);
}
