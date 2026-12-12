using System;
using System.IO;
using Microsoft.Win32;

namespace AegisX.Services;

/// <summary>
/// Manages unpackaged per-user Windows sign-in registration and two-way synchronization
/// with Windows <b>Task Manager -&gt; Startup apps</b> (non-admin HKCU registry keys).
/// </summary>
public sealed class StartupRegistrationService
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupApprovedRunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ValueName = "AegisX";
    private const string LegacyDaemonValueName = "AegisXDaemon";

    private static readonly byte[] EnabledApprovedBytes =
    [
        0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    ];

    /// <summary>
    /// Ensures <c>HKCU\...\Run\AegisX</c> is registered (updating its executable path if moved)
    /// without overwriting an existing <c>StartupApproved\Run\AegisX</c> user preference so AegisX
    /// stays visible in Task Manager -&gt; Startup apps and synced two-way.
    /// </summary>
    public void EnsureRegisteredForTaskManager()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            CleanupLegacyDaemonEntry();

            var exePath = ResolveCurrentExecutablePath();
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return;
            }

            string expectedCommand = $"\"{exePath}\" --startup";
            using var runKey = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
            if (runKey is null)
            {
                return;
            }

            var currentCommand = runKey.GetValue(ValueName) as string;
            if (!string.Equals(currentCommand, expectedCommand, StringComparison.OrdinalIgnoreCase))
            {
                runKey.SetValue(ValueName, expectedCommand, RegistryValueKind.String);
            }

            using var approvedKey = Registry.CurrentUser.CreateSubKey(StartupApprovedRunKeyPath, writable: true);
            if (approvedKey is not null && approvedKey.GetValue(ValueName) is not byte[])
            {
                // Default new installations to Disabled in StartupApproved until enabled via Settings or Task Manager.
                approvedKey.SetValue(ValueName, BuildDisabledApprovedBytes(), RegistryValueKind.Binary);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("StartupRegistration", "Failed synchronizing Task Manager startup entry.", ex);
        }
    }

    public bool IsStartupEnabled()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            var runValue = runKey?.GetValue(ValueName) as string;
            if (string.IsNullOrWhiteSpace(runValue))
            {
                return false;
            }

            using var approvedKey = Registry.CurrentUser.OpenSubKey(StartupApprovedRunKeyPath, writable: false);
            if (approvedKey?.GetValue(ValueName) is byte[] bytes && bytes.Length >= 4)
            {
                // Windows Task Manager uses 0x02 (and 0x06) for Enabled, 0x03 (or other odd codes) for Disabled.
                return bytes[0] == 0x02 || bytes[0] == 0x06;
            }

            // Presence in Run without a StartupApproved override means Windows runs it at sign-in.
            return true;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("StartupRegistration", "Failed reading Windows startup status.", ex);
            return false;
        }
    }

    public bool SetStartupEnabled(bool enable)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            CleanupLegacyDaemonEntry();

            var exePath = ResolveCurrentExecutablePath();
            if (string.IsNullOrWhiteSpace(exePath))
            {
                AegisClientLogger.Warn("StartupRegistration", "Could not resolve AegisX.exe path for Windows startup registration.");
                return false;
            }

            using var runKey = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
            if (runKey is null)
            {
                return false;
            }

            runKey.SetValue(ValueName, $"\"{exePath}\" --startup", RegistryValueKind.String);

            using var approvedKey = Registry.CurrentUser.CreateSubKey(StartupApprovedRunKeyPath, writable: true);
            if (approvedKey is null)
            {
                return false;
            }

            approvedKey.SetValue(
                ValueName,
                enable ? EnabledApprovedBytes : BuildDisabledApprovedBytes(),
                RegistryValueKind.Binary);

            AegisClientLogger.Info("StartupRegistration", $"Set Windows startup to {(enable ? "Enabled" : "Disabled")} ({exePath}).");
            return true;
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("StartupRegistration", "Failed updating Windows startup registry entries.", ex);
            return false;
        }
    }

    private static byte[] BuildDisabledApprovedBytes()
    {
        byte[] result = new byte[12];
        result[0] = 0x03;
        byte[] timeBytes = BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc());
        Buffer.BlockCopy(timeBytes, 0, result, 4, 8);
        return result;
    }

    private static string? ResolveCurrentExecutablePath()
    {
        var procPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(procPath) &&
            Path.GetFileName(procPath).Equals("AegisX.exe", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(procPath))
        {
            return Path.GetFullPath(procPath);
        }

        var candidate = Path.Combine(AppContext.BaseDirectory, "AegisX.exe");
        return File.Exists(candidate) ? Path.GetFullPath(candidate) : null;
    }

    private static void CleanupLegacyDaemonEntry()
    {
        try
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
            runKey?.DeleteValue(LegacyDaemonValueName, throwOnMissingValue: false);

            using var approvedKey = Registry.CurrentUser.OpenSubKey(StartupApprovedRunKeyPath, writable: true);
            approvedKey?.DeleteValue(LegacyDaemonValueName, throwOnMissingValue: false);
        }
        catch
        {
        }
    }
}
