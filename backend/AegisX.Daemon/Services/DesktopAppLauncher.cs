using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

// This class opens the AegisX desktop window (or brings it to the front if it is already open).
public sealed class DesktopAppLauncher
{
    // Windows numbers (codes) that tell a window to un-minimize (9) or simply show up (5).
    private const int SwRestore = 9;
    private const int SwShow = 5;

    private readonly ILogger<DesktopAppLauncher> _logger;

    // Built-in Windows function to show or un-minimize a window.
    [DllImport("user32.dll")]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    // Built-in Windows function to bring a window in front of all other windows.
    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);

    // Built-in Windows function to check if a window is currently minimized.
    [DllImport("user32.dll")]
    private static extern bool IsIconic(nint hWnd);

    // The small text file where AegisX.exe writes its own folder location when it runs.
    // Path looks like: C:\Users\<You>\AppData\Local\AegisX\ui-exe-path.txt
    public static string UiPathHintFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "AegisX",
        "ui-exe-path.txt");

    public DesktopAppLauncher(ILogger<DesktopAppLauncher> logger)
    {
        _logger = logger;
    }

    // Called when you double-click the tray icon or click "Open AegisX".
    public void OpenOrFocusDesktopApp()
    {
        try
        {
            // Step 1: Check if AegisX desktop app is already running and has an open window.
            var existing = Process.GetProcessesByName("AegisX")
                .FirstOrDefault(p => p.MainWindowHandle != nint.Zero);

            if (existing is not null)
            {
                // If it is minimized, restore it; otherwise just make sure it is visible.
                ShowWindow(
                    existing.MainWindowHandle,
                    IsIconic(existing.MainWindowHandle) ? SwRestore : SwShow);

                // Bring the window to the very front of the screen.
                SetForegroundWindow(existing.MainWindowHandle);
                return;
            }

            // Step 2: The desktop app is closed, so find where AegisX.exe is located.
            var exePath = ResolveDesktopExePath();
            if (exePath is null)
            {
                _logger.LogWarning(
                    "Could not find AegisX.exe. Run AegisX.exe once so its path is saved to {HintFile}.",
                    UiPathHintFile);
                return;
            }

            // Start AegisX.exe like double-clicking it in File Explorer.
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = Path.GetDirectoryName(exePath),
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to open or focus AegisX desktop window.");
        }
    }

    public void LaunchTrayMenu(int cursorX, int cursorY)
    {
        try
        {
            var exePath = ResolveDesktopExePath();
            if (exePath is null)
            {
                _logger.LogWarning(
                    "Could not find AegisX.exe for tray menu. Run AegisX.exe once so its path is saved to {HintFile}.",
                    UiPathHintFile);
                return;
            }

            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--tray-menu {cursorX} {cursorY}",
                WorkingDirectory = Path.GetDirectoryName(exePath),
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to launch WinUI 3 tray menu.");
        }
    }

    // Looks for AegisX.exe in two places.
    private static string? ResolveDesktopExePath()
    {
        // Place 1: Right next to AegisX.Daemon.exe (useful when you publish/package the app).
        var siblingPath = Path.Combine(AppContext.BaseDirectory, "AegisX.exe");
        if (File.Exists(siblingPath))
            return siblingPath;

        // Place 2: Read the saved location from ui-exe-path.txt (useful during development/Debug).
        if (File.Exists(UiPathHintFile))
        {
            var savedPath = File.ReadAllText(UiPathHintFile).Trim();
            if (File.Exists(savedPath))
                return savedPath;
        }

        // Could not find it anywhere.
        return null;
    }
}