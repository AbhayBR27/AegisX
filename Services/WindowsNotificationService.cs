using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using Microsoft.Win32;
using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;
using WinRT.Interop;

namespace AegisX.Services;

/// <summary>
/// Manages native Windows Toast Notifications for interactive CLI agent launch prompts
/// when the system-wide Block Agents policy is set to <c>AskUser</c>.
/// Uses Windows App SDK <see cref="AppNotificationManager"/> as primary transport and falls back
/// automatically to inbox WinRT <see cref="ToastNotificationManager"/> in unpackaged/self-contained runs.
/// </summary>
public sealed class WindowsNotificationService : IDisposable
{
    private const string ToastGroup = "aegisx-cliguard";
    private const string DefaultAppUserModelId = "AegisX.Desktop.App";
    private const string LegacyBrokenCustomActivatorClsid = "{8F4D9C2E-6E6A-4F84-9D31-3D28A0C7E91A}";
    private const uint FlashwAll = 0x00000003;
    private const uint FlashwTimerNoFg = 0x0000000C;

    private readonly ConcurrentDictionary<string, byte> _activeTags = new(StringComparer.Ordinal);
    private string _effectiveAumid = DefaultAppUserModelId;
    private int _initialized;
    private int _appNotificationRegistered;
    private int _fallbackToastEnabled;
    private int _disposed;

    public event Action<string, bool>? CliApprovalDecisionSubmitted;
    public event Action? NotificationBodyActivated;

    public void Initialize()
    {
        if (Volatile.Read(ref _disposed) != 0 || Interlocked.Exchange(ref _initialized, 1) != 0)
        {
            return;
        }

        Uri? iconUri = PrepareUnpackagedIdentityAndIcon();

        try
        {
            if (AppNotificationManager.IsSupported())
            {
                var manager = AppNotificationManager.Default;
                manager.NotificationInvoked -= OnNotificationInvoked;
                manager.NotificationInvoked += OnNotificationInvoked;

                if (iconUri is not null)
                {
                    manager.Register("AegisX", iconUri);
                }
                else
                {
                    manager.Register();
                }

                // Refresh effective AUMID in case Windows App SDK assigned one.
                if (TryGetProcessAppUserModelId(out var sdkAumid) && !string.IsNullOrWhiteSpace(sdkAumid))
                {
                    _effectiveAumid = sdkAumid;
                }

                Volatile.Write(ref _appNotificationRegistered, 1);
                AegisClientLogger.Info("Notifications", $"AppNotificationManager registered cleanly (AUMID='{_effectiveAumid}').");
                return;
            }

            AegisClientLogger.Warn("Notifications", "AppNotificationManager.IsSupported() returned false; enabling WinRT ToastNotificationManager fallback.");
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"AppNotificationManager.Register() failed; enabling WinRT ToastNotificationManager fallback. Error: {ex.Message}", ex);
        }

        Volatile.Write(ref _fallbackToastEnabled, 1);
    }

    public void ShowCliApprovalNotification(CliApprovalPromptDto prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        AlertMainWindow();

        if (Volatile.Read(ref _initialized) == 0)
        {
            Initialize();
        }

        string terminalLabel = !string.IsNullOrWhiteSpace(prompt.TerminalHost) && !string.IsNullOrWhiteSpace(prompt.ShellProcess)
            ? $"{prompt.TerminalHost} · {prompt.ShellProcess}"
            : !string.IsNullOrWhiteSpace(prompt.TerminalHost)
                ? prompt.TerminalHost!
                : !string.IsNullOrWhiteSpace(prompt.ShellProcess)
                    ? prompt.ShellProcess!
                    : "Terminal";

        string? path = !string.IsNullOrWhiteSpace(prompt.ProjectPath)
            ? prompt.ProjectPath
            : prompt.WorkingDirectory;
        string folderLabel = !string.IsNullOrWhiteSpace(prompt.ProjectName) && !string.IsNullOrWhiteSpace(path)
            ? $"{prompt.ProjectName} ({path})"
            : !string.IsNullOrWhiteSpace(path)
                ? path!
                : "System-Wide / No Workspace";

        if (Volatile.Read(ref _appNotificationRegistered) != 0)
        {
            try
            {
                var builder = new AppNotificationBuilder()
                    .AddArgument("requestId", prompt.RequestId)
                    .SetTag(prompt.RequestId)
                    .SetGroup(ToastGroup)
                    .SetScenario(AppNotificationScenario.Urgent)
                    .AddText($"CLI Agent Launch Requested: {prompt.AgentName}")
                    .AddText($"PID {prompt.Pid} · {prompt.ProcessName} ({terminalLabel})")
                    .AddText($"Project: {folderLabel}")
                    .AddButton(
                        new AppNotificationButton("Allow")
                            .AddArgument("action", "allow")
                            .AddArgument("requestId", prompt.RequestId))
                    .AddButton(
                        new AppNotificationButton("Block")
                            .AddArgument("action", "block")
                            .AddArgument("requestId", prompt.RequestId));

                var notification = builder.BuildNotification();
                _activeTags[prompt.RequestId] = 1;
                AppNotificationManager.Default.Show(notification);
                AegisClientLogger.Info("Notifications", $"Displayed AppNotification toast for CLI request '{prompt.RequestId}' ({prompt.AgentName}, PID {prompt.Pid}).");
                return;
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("Notifications", $"AppNotificationManager.Show() failed for '{prompt.RequestId}'; attempting WinRT toast fallback.", ex);
                Volatile.Write(ref _fallbackToastEnabled, 1);
            }
        }

        TryShowWinRtToastFallback(prompt, terminalLabel, folderLabel);
    }

    private void TryShowWinRtToastFallback(
        CliApprovalPromptDto prompt,
        string terminalLabel,
        string folderLabel)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var title = SecurityElement.Escape($"CLI Agent Launch Requested: {prompt.AgentName}") ?? "CLI Agent Launch Requested";
            var line1 = SecurityElement.Escape($"PID {prompt.Pid} · {prompt.ProcessName} ({terminalLabel})") ?? $"PID {prompt.Pid}";
            var line2 = SecurityElement.Escape($"Project: {folderLabel}") ?? "Project";
            var bodyLaunch = SecurityElement.Escape($"requestId={Uri.EscapeDataString(prompt.RequestId)}") ?? string.Empty;
            var allowArgs = SecurityElement.Escape($"action=allow;requestId={Uri.EscapeDataString(prompt.RequestId)}") ?? string.Empty;
            var blockArgs = SecurityElement.Escape($"action=block;requestId={Uri.EscapeDataString(prompt.RequestId)}") ?? string.Empty;

            var toastXml = $"""
                <toast scenario="urgent" launch="{bodyLaunch}">
                  <visual>
                    <binding template="ToastGeneric">
                      <text>{title}</text>
                      <text>{line1}</text>
                      <text>{line2}</text>
                    </binding>
                  </visual>
                  <actions>
                    <action content="Allow" arguments="{allowArgs}" activationType="foreground" />
                    <action content="Block" arguments="{blockArgs}" activationType="foreground" />
                  </actions>
                </toast>
                """;

            var doc = new XmlDocument();
            doc.LoadXml(toastXml);

            var toast = new ToastNotification(doc)
            {
                Tag = prompt.RequestId,
                Group = ToastGroup
            };
            toast.Activated += OnWinRtToastActivated;

            _activeTags[prompt.RequestId] = 1;
            var notifier = ToastNotificationManager.CreateToastNotifier(_effectiveAumid);
            notifier.Show(toast);
            AegisClientLogger.Info("Notifications", $"Displayed WinRT fallback toast (AUMID='{_effectiveAumid}') for CLI request '{prompt.RequestId}'.");
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("Notifications", $"WinRT ToastNotificationManager fallback failed for CLI request '{prompt.RequestId}' (AUMID='{_effectiveAumid}').", ex);
        }
    }

    private Uri? PrepareUnpackagedIdentityAndIcon()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        // 1. Resolve or assign process AppUserModelId cleanly.
        if (TryGetProcessAppUserModelId(out var existingAumid) && !string.IsNullOrWhiteSpace(existingAumid))
        {
            _effectiveAumid = existingAumid;
        }
        else
        {
            try
            {
                int hr = SetCurrentProcessExplicitAppUserModelID(DefaultAppUserModelId);
                if (hr == 0 || (TryGetProcessAppUserModelId(out var resolvedAumid) && !string.IsNullOrWhiteSpace(resolvedAumid)))
                {
                    _effectiveAumid = DefaultAppUserModelId;
                }
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("Notifications", $"SetCurrentProcessExplicitAppUserModelID failed: {ex.Message}", ex);
            }
        }

        // 2. Remove any legacy unimplemented CustomActivator CLSID written by earlier builds so
        //    AppNotificationManager.Register() and Action Center do not fail COM activation.
        try
        {
            using (var clsidRoot = Registry.CurrentUser.OpenSubKey(@"Software\Classes\CLSID", writable: true))
            {
                clsidRoot?.DeleteSubKeyTree(LegacyBrokenCustomActivatorClsid, throwOnMissingSubKey: false);
            }
        }
        catch
        {
        }

        Uri? iconUri = ResolveAppIconUri();

        // 3. Ensure HKCU AppUserModelId metadata exists (DisplayName + file:/// IconUri) without setting
        //    a manual CustomActivator GUID.
        try
        {
            using var aumidKey = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{_effectiveAumid}", writable: true);
            if (aumidKey is not null)
            {
                aumidKey.SetValue("DisplayName", "AegisX", RegistryValueKind.String);
                if (iconUri is not null)
                {
                    aumidKey.SetValue("IconUri", iconUri.AbsoluteUri, RegistryValueKind.String);
                }

                var currentCustomActivator = aumidKey.GetValue("CustomActivator") as string;
                if (string.Equals(currentCustomActivator, LegacyBrokenCustomActivatorClsid, StringComparison.OrdinalIgnoreCase))
                {
                    aumidKey.DeleteValue("CustomActivator", throwOnMissingValue: false);
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Unable to update HKCU AppUserModelId '{_effectiveAumid}' metadata.", ex);
        }

        return iconUri;
    }

    private static Uri? ResolveAppIconUri()
    {
        try
        {
            string iconPath = Path.Combine(AppContext.BaseDirectory, "aegis-logo.ico");
            if (!File.Exists(iconPath))
            {
                string pngPath = Path.Combine(AppContext.BaseDirectory, "Assets", "Square150x150Logo.png");
                if (File.Exists(pngPath))
                {
                    iconPath = pngPath;
                }
            }

            return File.Exists(iconPath) ? new Uri(Path.GetFullPath(iconPath)) : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryGetProcessAppUserModelId(out string? appId)
    {
        appId = null;
        IntPtr rawPtr = IntPtr.Zero;
        try
        {
            int hr = GetCurrentProcessExplicitAppUserModelID(out rawPtr);
            if (hr == 0 && rawPtr != IntPtr.Zero)
            {
                appId = Marshal.PtrToStringUni(rawPtr)?.Trim();
                return !string.IsNullOrWhiteSpace(appId);
            }
        }
        catch
        {
        }
        finally
        {
            if (rawPtr != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(rawPtr);
            }
        }

        return false;
    }

    private static void AlertMainWindow()
    {
        var window = App.MainWindowInstance;
        if (window is null)
        {
            return;
        }

        window.DispatcherQueue?.TryEnqueue(() =>
        {
            try
            {
                nint hwnd = WindowNative.GetWindowHandle(window);
                if (hwnd == IntPtr.Zero)
                {
                    return;
                }

                var info = new FlashWInfo
                {
                    cbSize = (uint)Marshal.SizeOf<FlashWInfo>(),
                    hwnd = hwnd,
                    dwFlags = FlashwAll | FlashwTimerNoFg,
                    uCount = 5,
                    dwTimeout = 0
                };
                _ = FlashWindowEx(ref info);
            }
            catch
            {
            }
        });
    }

    public void RemoveCliApprovalNotification(string requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return;
        }

        _activeTags.TryRemove(requestId, out _);

        if (Volatile.Read(ref _appNotificationRegistered) != 0)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await AppNotificationManager.Default.RemoveByTagAsync(requestId);
                }
                catch
                {
                }
            });
        }

        if (Volatile.Read(ref _fallbackToastEnabled) != 0 && OperatingSystem.IsWindows())
        {
            try
            {
                ToastNotificationManager.History.Remove(requestId, ToastGroup, _effectiveAumid);
            }
            catch
            {
            }
        }
    }

    private void OnNotificationInvoked(AppNotificationManager sender, AppNotificationActivatedEventArgs args)
    {
        try
        {
            var arguments = args.Arguments;
            if (arguments is not null &&
                arguments.TryGetValue("action", out var action) &&
                arguments.TryGetValue("requestId", out var requestId) &&
                !string.IsNullOrWhiteSpace(requestId))
            {
                bool allow = string.Equals(action, "allow", StringComparison.OrdinalIgnoreCase);
                _activeTags.TryRemove(requestId, out _);
                CliApprovalDecisionSubmitted?.Invoke(requestId, allow);
                return;
            }

            NotificationBodyActivated?.Invoke();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "Error handling AppNotification toast activation.", ex);
        }
    }

    private void OnWinRtToastActivated(ToastNotification sender, object args)
    {
        try
        {
            if (args is ToastActivatedEventArgs toastArgs && !string.IsNullOrWhiteSpace(toastArgs.Arguments))
            {
                var parsed = ParseKeyValueArguments(toastArgs.Arguments);
                if (parsed.TryGetValue("action", out var action) &&
                    parsed.TryGetValue("requestId", out var requestId) &&
                    !string.IsNullOrWhiteSpace(requestId))
                {
                    bool allow = string.Equals(action, "allow", StringComparison.OrdinalIgnoreCase);
                    _activeTags.TryRemove(requestId, out _);
                    CliApprovalDecisionSubmitted?.Invoke(requestId, allow);
                    return;
                }
            }

            NotificationBodyActivated?.Invoke();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "Error handling WinRT toast activation.", ex);
        }
    }

    private static Dictionary<string, string> ParseKeyValueArguments(string rawArgs)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var parts = rawArgs.Split([';', '&'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq <= 0 || eq >= part.Length - 1)
            {
                continue;
            }

            var key = Uri.UnescapeDataString(part[..eq].Trim());
            var val = Uri.UnescapeDataString(part[(eq + 1)..].Trim());
            if (!string.IsNullOrWhiteSpace(key))
            {
                result[key] = val;
            }
        }
        return result;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (Interlocked.Exchange(ref _appNotificationRegistered, 0) != 0)
        {
            try
            {
                var manager = AppNotificationManager.Default;
                manager.NotificationInvoked -= OnNotificationInvoked;
                manager.Unregister();
            }
            catch (Exception ex)
            {
                AegisClientLogger.Info("Notifications", $"Ignoring error unregistering AppNotificationManager on exit: {ex.Message}");
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FlashWInfo
    {
        public uint cbSize;
        public nint hwnd;
        public uint dwFlags;
        public uint uCount;
        public uint dwTimeout;
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FlashWindowEx(ref FlashWInfo pwfi);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string appId);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetCurrentProcessExplicitAppUserModelID(out IntPtr appId);
}
