using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace AegisX.Daemon.Services;

// This class handles turning "Run on Windows startup" ON or OFF.
public sealed class StartupRegistrationService
{
    // This is the Windows Registry folder where Windows looks for apps to start when you log in.
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    // The name will save our app under inside that Windows Registry folder.
    private const string ValueName = "AegisXDaemon";

    private readonly ILogger<StartupRegistrationService> _logger;

    public StartupRegistrationService(ILogger<StartupRegistrationService> logger)
    {
        _logger = logger;
    }

    // Checks if AegisX Daemon is currently set to start with Windows (returns true or false).
    public bool IsEnabled()
    {
        try
        {
            // Open the Windows startup registry folder in read-only mode.
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);

            // Try to read our saved value.
            var value = key?.GetValue(ValueName) as string;

            // If a value exists and is not empty, startup is enabled.
            return !string.IsNullOrWhiteSpace(value);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read Windows startup registry entry.");
            return false;
        }
    }

    // Turns Windows startup ON (enable = true) or OFF (enable = false).
    public bool SetEnabled(bool enable)
    {
        try
        {
            // Open the Windows startup registry folder so we can edit it (create it if missing).
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
                ?? Registry.CurrentUser.CreateSubKey(RunKeyPath);

            if (enable)
            {
                // Find the exact file path of AegisX.Daemon.exe on this computer.
                var exePath = ResolveDaemonExePath();
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    _logger.LogWarning("Could not locate AegisX.Daemon.exe for Windows startup registration.");
                    return false;
                }

                // Save the path to Windows startup. Quotes handle spaces in folder names.
                key.SetValue(ValueName, $"\"{exePath}\" --background");
                _logger.LogInformation("Enabled Windows startup for {ExePath}", exePath);
            }
            else
            {
                // Remove our entry so Windows stops auto-starting the daemon.
                key.DeleteValue(ValueName, throwOnMissingValue: false);
                _logger.LogInformation("Disabled Windows startup for AegisX Daemon.");
            }

            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to update Windows startup registry entry.");
            return false;
        }
    }

    // Finds the full path to AegisX.Daemon.exe.
    private static string? ResolveDaemonExePath()
    {
        // Get the path of the program that is currently running.
        var processPath = Environment.ProcessPath;

        // Make sure it is actually AegisX.Daemon.exe (and not dotnet.exe).
        if (!string.IsNullOrWhiteSpace(processPath) &&
            Path.GetFileName(processPath).Equals("AegisX.Daemon.exe", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(processPath))
        {
            return processPath;
        }

        // Backup plan: look for AegisX.Daemon.exe in the same folder where the code is running.
        var siblingExe = Path.Combine(AppContext.BaseDirectory, "AegisX.Daemon.exe");
        return File.Exists(siblingExe) ? siblingExe : null;
    }
}