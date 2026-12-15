# AegisX Compact System Tray Menu — Architecture & Implementation Spec

This document specifies the complete frontend (WinUI 3 / XAML), Win32 shell interop, and backend (`AegisX.Daemon` Named Pipe IPC) architecture for the finalized **AegisX Compact System Tray Menu**.

---

## 1. Compact Layout & Geometry Specification

Designed to fit cleanly on small screens and high-DPI laptops (combined max width: `148 + 3 + 144 = 295px`).

### Visual Blueprint
```text
Primary Menu (148px)               Projects Submenu (144px — Right Only)
┌───────────────────────┐          ┌───────────────────────┐
│  ●  Open AegisX       │          │  ✓  AegisX           ▲│
├───────────────────────┤          │  ✓  BillingApi       █│  ← ScrollViewer
│  📁 Projects        › │ ───3px─▶ │  ○  ml-project       █│    (max 120px / 5 rows)
│  🛡 Agents Policy   › │          │  ✓  PaymentsApi      ▼│
│  ⚙  Settings          │          ├───────────────────────┤
├───────────────────────┤          │  +  Add Project       │  ← Pinned Footer
│  ⏻  Exit              │          └───────────────────────┘
└───────────────────────┘

Primary Menu (148px)               Agents Policy Submenu (126px — Right Only)
┌───────────────────────┐          ┌───────────────────┐
│  ●  Open AegisX       │          │  ●  Ask User      │
├───────────────────────┤          │  ○  Allow         │
│  📁 Projects        › │          │  ○  Block         │
│  🛡 Agents Policy   › │ ───3px─▶ └───────────────────┘
│  ⚙  Settings          │
├───────────────────────┤
│  ⏻  Exit              │
└───────────────────────┘
```

### Exact Dimensions & Tokens (`Styles/AegisTokens.xaml`)
| Property | Value | Notes |
| --- | --- | --- |
| Primary Menu Width | `148px` (DIP) | Fixed compact width |
| `Projects` Submenu Width | `144px` (DIP) | Right-aligned, `ScrollViewer` + pinned footer |
| `Agents Policy` Submenu Width | `126px` (DIP) | Right-aligned, 3 radio rows only |
| Row Height | `24px` | `FontSize="11"`, `Padding="6,0"`, `CornerRadius="4"` |
| Outer Padding | `3px` | Around menu stack |
| Corner Radius | `6px` | Windows 11 `DWMWCP_ROUND` (or `1px` border fallback on Win 10) |
| Primary ↔ Submenu Gap | `3px` | Included in hit-test bridge rect so gap clicks never dismiss |
| `Projects` ScrollViewer | `MaxHeight="120"` | Auto-clamps smaller on short displays; `+ Add Project` stays pinned |
| Empty State (0 projects) | `No projects yet` | Muted italic row above divider, `+ Add Project` below |
| Theme Tokens (Light) | Surface `#FFFFFF`, Hover `#E4EAE0`, Border `#DDE3D9`, Accent `#71977F` | Bound strictly via `{ThemeResource ...}` |
| Theme Tokens (Dark) | Surface `#242B25`, Hover `#2D362F`, Border `#374138`, Accent `#91B69A` | Synced with `DWMWA_USE_IMMERSIVE_DARK_MODE` (`20`) |

---

## 2. System Tray Behaviors & 4-Edge Taskbar Anchoring

### Core Interaction Invariants
1. **Right-Click Tray Icon Only to Open:**
   - Only `WM_RBUTTONUP` / `WM_CONTEXTMENU` on the AegisX `NOTIFYICONDATA` icon opens `TrayMenuWindow`.
   - Left-click on the tray icon does **not** open the menu.
   - `WM_LBUTTONDBLCLK` immediately restores or lazily creates `MainWindow` (`App.ShowOrRestoreMainWindow()`).
2. **Default Closed Submenus:**
   - Opening the tray menu always opens **only** the primary menu (`ActiveSubmenu = null`).
   - Clicking **Projects** or **Agents Policy** toggles its submenu strictly to the **right**. Clicking the other parent swaps immediately.
3. **4-Edge Taskbar & Overflow `^` Anchoring:**
   - Query `SHAppBarMessage(ABM_GETTASKBARPOS)` and `Shell_NotifyIconGetRect` (with `GetCursorPos` fallback) plus `MonitorFromPoint` / `GetMonitorInfoW` (`rcWork`):
     - **Bottom taskbar:** Menu opens strictly **above** the tray icon (or above `NotifyIconOverflowWindow` if inside `^`).
     - **Top taskbar:** Menu opens strictly **below** the tray icon / overflow tray.
     - **Left taskbar:** Menu opens strictly to the **right** of the tray icon / overflow tray.
     - **Right taskbar:** Menu opens strictly to the **left** of the tray icon / overflow tray.
   - When opening a right-side submenu near the right edge of `rcWork`, the primary menu nudges left *only* while the submenu is open, then returns beside the tray icon when closed.
4. **Hover & Tiny Internal Space Never Close the Menu:**
   - Hovering over the primary menu, submenu, or `3px` bridge gap never closes the menu.
   - Clicking outer `3px` padding, `1px` dividers, empty state text, scrollbar track, or the `3px` bridge gap never closes the menu.
   - Passive shell focus blips (`tooltips_class32`, `Shell_TrayWnd`, `NotifyIconOverflowWindow`, or Auto-Hide taskbar retraction) are ignored.
5. **Instant Outside-Click Dismiss (`0ms`):**
   - While `TrayMenuWindow` is visible, a lightweight `WH_MOUSE_LL` hook monitors `WM_LBUTTONDOWN`, `WM_RBUTTONDOWN`, `WM_MBUTTONDOWN`, and `WM_XBUTTONDOWN`.
   - Any click outside the combined bounding rects of the primary menu, active submenu, and `3px` bridge gap enqueues `HideMenu()` immediately (`0ms`) and unhooks `WH_MOUSE_LL`.
   - `Escape` also dismisses immediately.

---

## 3. Backend & IPC Architecture

The tray menu is a thin, responsive WinUI 3 surface wired directly to `AegisX.Daemon` over the User-SID-scoped Named Pipe (`\\.\pipe\aegisx-mcp-<UserSID>`) using NDJSON framing (`NdjsonPipeStream`).

```text
[TrayIconService (Win32 Message Window)]
       │ WM_RBUTTONUP / WM_LBUTTONDBLCLK
       ▼
[TrayMenuWindow (Pre-warmed WinUI 3 Window)]
       │
       ├── Open AegisX      ──▶ App.ShowOrRestoreMainWindow()
       ├── Settings         ──▶ App.ShowOrRestoreMainWindow(navigateTo: "Settings")
       ├── Add Project      ──▶ App.ShowOrRestoreMainWindow(openAddProjectDialog: true)
       ├── Project Toggle   ──▶ AegisPipeClient -> IPC: workspaces/toggle-guard
       ├── Agents Policy    ──▶ AegisPipeClient -> IPC: cli-guard/set-mode (150ms visual tick -> Hide)
       └── Exit             ──▶ App.ShutdownApplicationAsync()
                                  1. IsShuttingDown = true, HideMenu()
                                  2. Cancel AegisPipeClient & DaemonLifecycleService watchdogs
                                  3. Stop all AegisX.Daemon processes in current SessionId
                                  4. NIM_DELETE tray icon, destroy windows, unregister toasts, Exit(0)
```

### Live Data Hydration
- Before showing `TrayMenuWindow`, hydrate the in-memory project list (`MainViewModel.Workspaces`) and active CLI policy (`MainViewModel.CliExecutionMode`)—which are already kept in sync via `IpcEventBroadcaster` push events (`cli-guard.mode-changed`, workspace updates)—so opening the tray menu requires **zero blocking IPC calls** and renders with **0ms flicker**.
- Toggling a project row (`✓` / `○`) calls `MainViewModel.ToggleWorkspaceGuardAsync(workspaceId)` asynchronously without closing the menu.
- Selecting an `Agents Policy` radio row (`Ask User` / `Allow` / `Block`) calls `MainViewModel.SetCliExecutionModeAsync(mode)`, updates the dot immediately, and hides the menu after `150ms`.

---

## 4. WinUI 3 XAML (`Views/TrayMenuWindow.xaml`)

```xml
<Window
    x:Class="AegisX.Views.TrayMenuWindow"
    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">

    <!-- Root canvas holds Primary Menu + Right-Side Submenus in one borderless transparent-capable host
         OR primary menu + companion submenu window; single-window two-card Canvas/Grid eliminates
         cross-window focus flicker completely. -->
    <Grid
        x:Name="RootHost"
        Background="Transparent"
        PreviewKeyDown="RootHost_PreviewKeyDown">

        <!-- PRIMARY MENU (148px wide, 3px padding, 6px radius, 24px rows) -->
        <Border
            x:Name="PrimaryMenuBorder"
            Width="148"
            HorizontalAlignment="Left"
            VerticalAlignment="Top"
            Padding="3"
            CornerRadius="6"
            BorderThickness="1"
            Background="{ThemeResource SurfaceContainerBrush}"
            BorderBrush="{ThemeResource OutlineBrush}">
            <StackPanel Spacing="0">
                <!-- Row 1: Open AegisX -->
                <Button x:Name="BtnOpenAegis" Style="{StaticResource CompactTrayRowStyle}" Click="OnOpenAegisClick">
                    <Grid ColumnSpacing="6">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="12" />
                            <ColumnDefinition Width="*" />
                        </Grid.ColumnDefinitions>
                        <Ellipse Width="6" Height="6" Fill="{ThemeResource SemanticAllowedBrush}" VerticalAlignment="Center" HorizontalAlignment="Center" />
                        <TextBlock Grid.Column="1" Text="Open AegisX" FontSize="11" FontWeight="SemiBold" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" />
                    </Grid>
                </Button>

                <Rectangle Height="1" Margin="4,2" Fill="{ThemeResource OutlineBrush}" />

                <!-- Row 2: Projects -->
                <Button x:Name="BtnProjects" Style="{StaticResource CompactTrayRowStyle}" Click="OnProjectsToggleClick">
                    <Grid ColumnSpacing="6">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="12" />
                            <ColumnDefinition Width="*" />
                            <ColumnDefinition Width="10" />
                        </Grid.ColumnDefinitions>
                        <FontIcon Glyph="&#xE8B7;" FontSize="11" Foreground="{ThemeResource TextSecondaryBrush}" />
                        <TextBlock Grid.Column="1" Text="Projects" FontSize="11" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" />
                        <FontIcon Grid.Column="2" Glyph="&#xE76C;" FontSize="9" Foreground="{ThemeResource TextSecondaryBrush}" />
                    </Grid>
                </Button>

                <!-- Row 3: Agents Policy -->
                <Button x:Name="BtnPolicy" Style="{StaticResource CompactTrayRowStyle}" Click="OnPolicyToggleClick">
                    <Grid ColumnSpacing="6">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="12" />
                            <ColumnDefinition Width="*" />
                            <ColumnDefinition Width="10" />
                        </Grid.ColumnDefinitions>
                        <FontIcon Glyph="&#xEA18;" FontSize="11" Foreground="{ThemeResource TextSecondaryBrush}" />
                        <TextBlock Grid.Column="1" Text="Agents Policy" FontSize="11" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" />
                        <FontIcon Grid.Column="2" Glyph="&#xE76C;" FontSize="9" Foreground="{ThemeResource TextSecondaryBrush}" />
                    </Grid>
                </Button>

                <!-- Row 4: Settings -->
                <Button x:Name="BtnSettings" Style="{StaticResource CompactTrayRowStyle}" Click="OnSettingsClick">
                    <Grid ColumnSpacing="6">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="12" />
                            <ColumnDefinition Width="*" />
                        </Grid.ColumnDefinitions>
                        <FontIcon Glyph="&#xE713;" FontSize="11" Foreground="{ThemeResource TextSecondaryBrush}" />
                        <TextBlock Grid.Column="1" Text="Settings" FontSize="11" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" />
                    </Grid>
                </Button>

                <Rectangle Height="1" Margin="4,2" Fill="{ThemeResource OutlineBrush}" />

                <!-- Row 5: Exit -->
                <Button x:Name="BtnExit" Style="{StaticResource CompactTrayDangerRowStyle}" Click="OnExitClick">
                    <Grid ColumnSpacing="6">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="12" />
                            <ColumnDefinition Width="*" />
                        </Grid.ColumnDefinitions>
                        <FontIcon Glyph="&#xE7E8;" FontSize="11" Foreground="{ThemeResource TextSecondaryBrush}" />
                        <TextBlock Grid.Column="1" Text="Exit" FontSize="11" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" />
                    </Grid>
                </Button>
            </StackPanel>
        </Border>
    </Grid>
</Window>
```

### Submenu Surface (`Projects` with `ScrollViewer` + Pinned Footer)
*(Hosted inside a companion pre-warmed `TraySubmenuWindow`—so both primary and submenu have independent crisp Windows 11 hardware rounded corners and drop shadows—positioned strictly `3px` to the right of `TrayMenuWindow`.)*

```xml
<Border
    x:Name="ProjectsSubmenuBorder"
    Width="144"
    Padding="3"
    CornerRadius="6"
    BorderThickness="1"
    Background="{ThemeResource SurfaceContainerBrush}"
    BorderBrush="{ThemeResource OutlineBrush}">
    <Grid>
        <Grid.RowDefinitions>
            <RowDefinition Height="*" />
            <RowDefinition Height="Auto" />
        </Grid.RowDefinitions>

        <!-- ScrollViewer: Only the project list scrolls (max 120px = 5 rows) -->
        <ScrollViewer
            x:Name="ProjectsScrollViewer"
            Grid.Row="0"
            MaxHeight="120"
            VerticalScrollBarVisibility="Auto"
            HorizontalScrollBarVisibility="Disabled">
            <StackPanel x:Name="ProjectsListPanel" Spacing="0" />
        </ScrollViewer>

        <!-- Pinned Footer: Always anchored at bottom -->
        <StackPanel Grid.Row="1" Spacing="0">
            <Rectangle Height="1" Margin="4,2" Fill="{ThemeResource OutlineBrush}" />
            <Button x:Name="BtnAddProject" Style="{StaticResource CompactTrayRowStyle}" Click="OnAddProjectClick">
                <Grid ColumnSpacing="6">
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="12" />
                        <ColumnDefinition Width="*" />
                    </Grid.ColumnDefinitions>
                    <FontIcon Glyph="&#xE710;" FontSize="10" Foreground="{ThemeResource AegisAccentBrush}" />
                    <TextBlock Grid.Column="1" Text="Add Project" FontSize="11" FontWeight="Medium" VerticalAlignment="Center" />
                </Grid>
            </Button>
        </StackPanel>
    </Grid>
</Border>
```

---

## 5. C# (.NET 8) Implementation Blueprint

### A. `Services/TrayIconService.cs` (Right-Click Only + Double-Click Restore)
```csharp
private const uint WM_LBUTTONDBLCLK = 0x0203;
private const uint WM_RBUTTONUP = 0x0205;
private const uint WM_CONTEXTMENU = 0x007B;

private nint TrayWndProc(nint hwnd, uint msg, nint wParam, nint lParam)
{
    if (msg == WM_TRAYICON)
    {
        uint mouseMsg = (uint)(lParam.ToInt64() & 0xFFFF);
        switch (mouseMsg)
        {
            case WM_RBUTTONUP:
            case WM_CONTEXTMENU:
                // Only right-click opens the compact tray menu
                _dispatcher.TryEnqueue(() => _onRightClick());
                return 0;

            case WM_LBUTTONDBLCLK:
                // Instant restore / lazy creation of MainWindow
                _dispatcher.TryEnqueue(() => _onDoubleClick());
                return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}
```

### B. `Views/TrayMenuWindow.xaml.cs` (4-Edge Anchoring, Right-Only Submenu, `WH_MOUSE_LL` Outside-Click Dismiss)
```csharp
public sealed partial class TrayMenuWindow : Window
{
    private const int MainWidthDip = 148;
    private const int ProjectsSubWidthDip = 144;
    private const int PolicySubWidthDip = 126;
    private const int SubmenuGapDip = 3;
    private const int EdgeMarginDip = 6;
    private const int OpenGraceMs = 150;

    private readonly nint _hwnd;
    private nint _mouseHook;
    private LowLevelMouseProc? _mouseHookProc; // Pinned in instance field to prevent GC
    private long _openedAtTick;
    private PointInt32 _basePrimaryPos;
    private string? _activeSubmenu; // null | "projects" | "policy"

    public void ShowNearTrayIcon(RECT? trayIconRect, POINT cursorPos)
    {
        _activeSubmenu = null;
        HideSubmenu();

        // 1. Force layout & scale by monitor DPI
        RootHost.UpdateLayout();
        double scale = GetDpiForWindow(_hwnd) / 96.0;
        int wPx = (int)Math.Ceiling(MainWidthDip * scale);
        int hPx = (int)Math.Ceiling(Math.Max(PrimaryMenuBorder.ActualHeight, 136) * scale);
        int gapPx = (int)Math.Ceiling(6 * scale);
        int marginPx = (int)Math.Ceiling(EdgeMarginDip * scale);

        // 2. Query rcWork and Taskbar Edge (ABM_GETTASKBARPOS)
        RECT work = GetMonitorWorkArea(cursorPos);
        uint dock = GetTaskbarEdge(); // 0=Left, 1=Top, 2=Right, 3=Bottom

        RECT anchor = trayIconRect ?? new RECT { Left = cursorPos.X, Top = cursorPos.Y, Right = cursorPos.X, Bottom = cursorPos.Y };
        int centerX = (anchor.Left + anchor.Right) / 2;
        int centerY = (anchor.Top + anchor.Bottom) / 2;

        // 3. Strictly open ABOVE / BELOW / RIGHT / LEFT of tray icon based on taskbar edge
        int x = dock switch
        {
            0 => work.Left + gapPx,                 // Left taskbar -> open RIGHT
            2 => work.Right - wPx - gapPx,          // Right taskbar -> open LEFT
            _ => centerX - (wPx / 2),               // Top / Bottom -> center horizontally on icon
        };
        int y = dock switch
        {
            1 => work.Top + gapPx,                  // Top taskbar -> open BELOW
            3 => work.Bottom - hPx - gapPx,         // Bottom taskbar -> open ABOVE
            _ => centerY - (hPx / 2),               // Left / Right -> center vertically on icon
        };

        x = Math.Clamp(x, work.Left + marginPx, Math.Max(work.Left + marginPx, work.Right - wPx - marginPx));
        y = Math.Clamp(y, work.Top + marginPx, Math.Max(work.Top + marginPx, work.Bottom - hPx - marginPx));

        _basePrimaryPos = new PointInt32(x, y);
        AppWindow.MoveAndResize(new RectInt32(x, y, wPx, hPx));
        SetWindowPos(_hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
        AppWindow.Show(true);
        SetForegroundWindow(_hwnd);

        _openedAtTick = Environment.TickCount64;
        InstallMouseHook();
    }

    private nint MouseHookCallback(int nCode, nint wParam, nint lParam)
    {
        if (nCode >= 0 && Environment.TickCount64 - _openedAtTick > OpenGraceMs)
        {
            int msg = (int)wParam;
            if (msg is WM_LBUTTONDOWN or WM_RBUTTONDOWN or WM_MBUTTONDOWN or WM_XBUTTONDOWN)
            {
                var info = Marshal.PtrToStructure<MSLLHOOKSTRUCT>(lParam);
                if (!IsPointInsideMenuOrSubmenuOrBridge(info.pt))
                {
                    DispatcherQueue.TryEnqueue(HideMenu);
                }
            }
        }
        return CallNextHookEx(_mouseHook, nCode, wParam, lParam);
    }

    private bool IsPointInsideMenuOrSubmenuOrBridge(POINT pt)
    {
        if (!GetWindowRect(_hwnd, out RECT mainRect)) return false;
        if (PtInRect(mainRect, pt, pad: 2)) return true;

        if (_submenuWindow is { IsVisible: true } && GetWindowRect(_submenuWindow.Hwnd, out RECT subRect))
        {
            if (PtInRect(subRect, pt, pad: 2)) return true;

            // Include the 3px bridge gap between primary menu and right-side submenu
            var bridge = new RECT
            {
                Left = Math.Min(mainRect.Right, subRect.Left) - 2,
                Right = Math.Max(mainRect.Right, subRect.Left) + 2,
                Top = Math.Min(mainRect.Top, subRect.Top),
                Bottom = Math.Max(mainRect.Bottom, subRect.Bottom),
            };
            if (PtInRect(bridge, pt, pad: 0)) return true;
        }
        return false;
    }
}
```

---

## 6. Verification Checklist
1. **Right-Click Only:** Left-clicking the tray icon does nothing; right-clicking opens the `148px` primary menu with no submenu open by default; double-clicking restores `MainWindow`.
2. **4-Edge Anchoring:** Menu opens strictly above (`Bottom`), below (`Top`), right (`Left`), or left (`Right`) of the tray icon (and Overflow `^` without closing `^`).
3. **Right-Only Submenus & ScrollViewer:** Clicking `Projects` opens the `144px` flyout strictly to the right (nudging the primary menu left if near the right edge), with only the project list scrolling and `+ Add Project` pinned at the bottom.
4. **Hover, Tiny Spaces & Auto-Hide Immunity:** Hovering over the menu, clicking `3px` padding/dividers/gaps, or letting an Auto-Hide taskbar retract never closes the menu.
5. **0ms Outside-Click Dismiss & Full Exit:** Clicking anywhere outside closes the menu immediately; clicking **Exit** terminates both `AegisX.exe` and `AegisX.Daemon.exe`.