using System;
using System.IO;
using System.Runtime.InteropServices;

namespace AegisX.Services;

/// <summary>
/// Manages the single Win32 <c>Shell_NotifyIconW</c> system tray icon owned by <c>AegisX.exe</c>.
/// Routes <c>WM_LBUTTONDBLCLK</c> to restore/open <see cref="MainWindow"/> and
/// <c>WM_RBUTTONUP</c> / <c>WM_CONTEXTMENU</c> to reveal the pre-warmed WinUI 3 <c>TrayMenuWindow</c>.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private const uint WmUser = 0x0400;
    private const uint WmTrayCallback = WmUser + 0x101;
    private const uint WmDestroy = 0x0002;
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;

    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x00000010;
    private const int SmCxSmIcon = 49;
    private const int SmCySmIcon = 50;
    private static readonly nint IdiShield = 32518;

    private delegate nint WndProcDelegate(nint hWnd, uint msg, nuint wParam, nint lParam);

    private readonly Action _onDoubleClick;
    private readonly Action _onContextMenuRequested;
    private readonly string _windowClassName = $"AegisX_TrayHost_{Guid.NewGuid():N}";

    private WndProcDelegate? _wndProcDelegate;
    private nint _hwnd;
    private nint _hIcon;
    private uint _taskbarCreatedMsg;
    private long _lastRightClickTick;
    private bool _iconAdded;
    private bool _disposed;

    public TrayIconService(Action onDoubleClick, Action onContextMenuRequested)
    {
        _onDoubleClick = onDoubleClick ?? throw new ArgumentNullException(nameof(onDoubleClick));
        _onContextMenuRequested = onContextMenuRequested ?? throw new ArgumentNullException(nameof(onContextMenuRequested));
    }

    public void Initialize(string tooltip = "AegisX — Developer Security Console")
    {
        if (_disposed || _hwnd != nint.Zero || !OperatingSystem.IsWindows())
        {
            return;
        }

        _taskbarCreatedMsg = RegisterWindowMessageW("TaskbarCreated");
        _wndProcDelegate = WndProc;

        var hInstance = GetModuleHandleW(null);
        var wndClass = new WndClassExW
        {
            cbSize = (uint)Marshal.SizeOf<WndClassExW>(),
            lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProcDelegate),
            hInstance = hInstance,
            lpszClassName = _windowClassName
        };

        if (RegisterClassExW(ref wndClass) == 0)
        {
            AegisClientLogger.Warn("TrayIcon", $"RegisterClassExW failed ({Marshal.GetLastWin32Error()}).");
            return;
        }

        // Top-level hidden window (not HWND_MESSAGE) so Explorer TaskbarCreated broadcasts still arrive.
        _hwnd = CreateWindowExW(
            dwExStyle: 0,
            lpClassName: _windowClassName,
            lpWindowName: "AegisX Tray Host",
            dwStyle: 0,
            x: 0,
            y: 0,
            nWidth: 0,
            nHeight: 0,
            hWndParent: nint.Zero,
            hMenu: nint.Zero,
            hInstance: hInstance,
            lpParam: nint.Zero);

        if (_hwnd == nint.Zero)
        {
            AegisClientLogger.Warn("TrayIcon", $"CreateWindowExW failed ({Marshal.GetLastWin32Error()}).");
            UnregisterClassW(_windowClassName, hInstance);
            return;
        }

        _hIcon = LoadTrayIconHandle();
        AddOrUpdateNotifyIcon(tooltip, NimAdd);
    }

    public void UpdateTooltip(string tooltip)
    {
        if (_disposed || _hwnd == nint.Zero || !_iconAdded)
        {
            return;
        }

        AddOrUpdateNotifyIcon(tooltip, NimModify);
    }

    private void AddOrUpdateNotifyIcon(string tooltip, uint action)
    {
        var data = new NotifyIconDataW
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconDataW>(),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NifMessage | NifIcon | NifTip,
            uCallbackMessage = WmTrayCallback,
            hIcon = _hIcon,
            szTip = TruncateTooltip(tooltip)
        };

        if (Shell_NotifyIconW(action, ref data))
        {
            if (action == NimAdd)
            {
                _iconAdded = true;
            }
        }
        else if (action == NimAdd)
        {
            AegisClientLogger.Warn("TrayIcon", $"Shell_NotifyIconW(NIM_ADD) failed ({Marshal.GetLastWin32Error()}).");
        }
    }

    private static string TruncateTooltip(string? tooltip)
    {
        var text = string.IsNullOrWhiteSpace(tooltip) ? "AegisX" : tooltip.Trim();
        return text.Length > 127 ? text[..127] : text;
    }

    private static nint LoadTrayIconHandle()
    {
        string iconPath = Path.Combine(AppContext.BaseDirectory, "aegis-logo.ico");
        if (File.Exists(iconPath))
        {
            int cx = Math.Max(16, GetSystemMetrics(SmCxSmIcon));
            int cy = Math.Max(16, GetSystemMetrics(SmCySmIcon));
            nint loaded = LoadImageW(nint.Zero, iconPath, ImageIcon, cx, cy, LrLoadFromFile);
            if (loaded != nint.Zero)
            {
                return loaded;
            }
        }

        return LoadIconW(nint.Zero, IdiShield);
    }

    private nint WndProc(nint hWnd, uint msg, nuint wParam, nint lParam)
    {
        if (_taskbarCreatedMsg != 0 && msg == _taskbarCreatedMsg)
        {
            AddOrUpdateNotifyIcon("AegisX — Developer Security Console", NimAdd);
            return nint.Zero;
        }

        if (msg == WmTrayCallback)
        {
            uint mouseMsg = unchecked((uint)(lParam.ToInt64() & 0xFFFF));
            if (mouseMsg == WmLButtonDblClk)
            {
                try
                {
                    _onDoubleClick();
                }
                catch (Exception ex)
                {
                    AegisClientLogger.Warn("TrayIcon", "Tray double-click callback failed.", ex);
                }

                return nint.Zero;
            }

            if (mouseMsg == WmRButtonUp || mouseMsg == WmContextMenu)
            {
                long now = Environment.TickCount64;
                if (now - _lastRightClickTick > 80)
                {
                    _lastRightClickTick = now;
                    try
                    {
                        // Do not call SetForegroundWindow here so Windows keeps the system tray / overflow flyout open.
                        _onContextMenuRequested();
                    }
                    catch (Exception ex)
                    {
                        AegisClientLogger.Warn("TrayIcon", "Tray context menu callback failed.", ex);
                    }
                }

                return nint.Zero;
            }
        }

        if (msg == WmDestroy)
        {
            RemoveNotifyIcon();
        }

        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private void RemoveNotifyIcon()
    {
        if (!_iconAdded || _hwnd == nint.Zero)
        {
            return;
        }

        var data = new NotifyIconDataW
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconDataW>(),
            hWnd = _hwnd,
            uID = 1
        };

        _ = Shell_NotifyIconW(NimDelete, ref data);
        _iconAdded = false;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        RemoveNotifyIcon();

        if (_hwnd != nint.Zero)
        {
            _ = DestroyWindow(_hwnd);
            _hwnd = nint.Zero;
            _ = UnregisterClassW(_windowClassName, GetModuleHandleW(null));
        }

        if (_hIcon != nint.Zero)
        {
            _ = DestroyIcon(_hIcon);
            _hIcon = nint.Zero;
        }

        _wndProcDelegate = null;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WndClassExW
    {
        public uint cbSize;
        public uint style;
        public nint lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public nint hInstance;
        public nint hIcon;
        public nint hCursor;
        public nint hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public nint hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconDataW
    {
        public uint cbSize;
        public nint hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public nint hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public nint hBalloonIcon;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern nint GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW([In] ref WndClassExW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnregisterClassW(string lpClassName, nint hInstance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint CreateWindowExW(
        uint dwExStyle,
        string lpClassName,
        string lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyWindow(nint hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint LoadImageW(nint hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll")]
    private static extern nint LoadIconW(nint hInstance, nint lpIconName);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, [In] ref NotifyIconDataW lpData);
}
