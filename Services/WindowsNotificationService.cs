using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AegisX.Daemon.Contracts;
using AegisX.Helpers;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.Foundation;
using Windows.Graphics;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;
using Windows.UI;
using Windows.UI.Notifications;
using WinRT.Interop;

namespace AegisX.Services;

/// <summary>
/// Manages unpackaged native Windows Toast Notifications (via WinRT <see cref="ToastNotificationManager"/>)
/// and non-intrusive Do Not Disturb (DND) floating fallback cards for interactive CLI agent approvals.
/// </summary>
public sealed class WindowsNotificationService : IDisposable
{
    private const string ToastGroup = "aegisx-cli-guard";
    private const string DefaultAppUserModelId = "AegisX.Desktop.App";
    private const string LegacyBrokenCustomActivatorClsid = "{8F4D9C2E-6E6A-4F84-9D31-3D28A0C7E91A}";

    private const int QunsBusy = 2;
    private const int QunsRunningD3dFullScreen = 3;
    private const int QunsPresentationMode = 4;
    private const int QunsQuietTime = 7;

    private const int MaxTrackedRequestIds = 500;

    private sealed class BoundedRequestSet
    {
        private readonly int _capacity;
        private readonly object _gate = new();
        private readonly HashSet<string> _items = new(StringComparer.Ordinal);
        private readonly Queue<string> _order = new();

        public BoundedRequestSet(int capacity)
        {
            _capacity = Math.Max(1, capacity);
        }

        public bool Contains(string id)
        {
            lock (_gate)
            {
                return _items.Contains(id);
            }
        }

        public bool TryAdd(string id)
        {
            lock (_gate)
            {
                if (!_items.Add(id))
                {
                    return false;
                }

                _order.Enqueue(id);
                while (_order.Count > _capacity)
                {
                    var oldest = _order.Dequeue();
                    _items.Remove(oldest);
                }

                return true;
            }
        }

        public void Clear()
        {
            lock (_gate)
            {
                _items.Clear();
                _order.Clear();
            }
        }
    }

    private readonly BoundedRequestSet _shownRequestIds = new(MaxTrackedRequestIds);
    private readonly BoundedRequestSet _decidedRequestIds = new(MaxTrackedRequestIds);
    private readonly ConcurrentDictionary<string, CliApprovalPromptDto> _pendingPrompts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ToastNotification> _activeToasts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _tagByRequestId = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _requestIdByTag = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DndCliPromptWindow> _dndFallbacks = new(StringComparer.Ordinal);

    private Microsoft.UI.Dispatching.DispatcherQueue? _uiDispatcher;
    private Uri? _cachedPngLogoUri;
    private string _effectiveAumid = DefaultAppUserModelId;
    private volatile bool _isShuttingDown;
    private int _initialized;
    private int _disposed;

    public event Action<string, bool, string?>? CliApprovalDecisionSubmitted;

    // Retained cleanly for existing App lifecycle wiring; never invoked on CLI toast body clicks.
#pragma warning disable CS0067
    public event Action? NotificationBodyActivated;
#pragma warning restore CS0067

    public static void EnsureProcessAppUserModelIdEarly()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            int hr = SetCurrentProcessExplicitAppUserModelID(DefaultAppUserModelId);
            if (hr != 0)
            {
                AegisClientLogger.Warn("Notifications", $"Early SetCurrentProcessExplicitAppUserModelID returned 0x{hr:X8}.");
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Early SetCurrentProcessExplicitAppUserModelID failed: {ex.Message}", ex);
        }
    }

    public static void CleanupAllAegisCustomActivators()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var aumidKey = Registry.CurrentUser.OpenSubKey($@"Software\Classes\AppUserModelId\{DefaultAppUserModelId}", writable: true);
            if (aumidKey is not null)
            {
                if (aumidKey.GetValue("CustomActivator") is string clsid && !string.IsNullOrWhiteSpace(clsid))
                {
                    aumidKey.DeleteValue("CustomActivator", throwOnMissingValue: false);
                    TryDeleteAegisClsidSubkey(clsid.Trim());
                }

                aumidKey.DeleteValue("CustomActivator", throwOnMissingValue: false);
            }

            TryDeleteAegisClsidSubkey(LegacyBrokenCustomActivatorClsid);

            using var clsidRoot = Registry.CurrentUser.OpenSubKey(@"Software\Classes\CLSID", writable: true);
            if (clsidRoot is not null)
            {
                foreach (var subName in clsidRoot.GetSubKeyNames())
                {
                    try
                    {
                        using var localServer = clsidRoot.OpenSubKey($@"{subName}\LocalServer32", writable: false);
                        var cmd = localServer?.GetValue(null) as string;
                        if (!string.IsNullOrWhiteSpace(cmd) &&
                            cmd.Contains("AegisX.exe", StringComparison.OrdinalIgnoreCase))
                        {
                            clsidRoot.DeleteSubKeyTree(subName, throwOnMissingSubKey: false);
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Failed scrubbing stale COM CustomActivator keys: {ex.Message}", ex);
        }
    }

    private static void TryDeleteAegisClsidSubkey(string clsid)
    {
        if (string.IsNullOrWhiteSpace(clsid))
        {
            return;
        }

        try
        {
            using var clsidRoot = Registry.CurrentUser.OpenSubKey(@"Software\Classes\CLSID", writable: true);
            if (clsidRoot is null)
            {
                return;
            }

            if (string.Equals(clsid, LegacyBrokenCustomActivatorClsid, StringComparison.OrdinalIgnoreCase))
            {
                clsidRoot.DeleteSubKeyTree(clsid, throwOnMissingSubKey: false);
                return;
            }

            using var localServer = clsidRoot.OpenSubKey($@"{clsid}\LocalServer32", writable: false);
            var cmd = localServer?.GetValue(null) as string;
            if (string.IsNullOrWhiteSpace(cmd) ||
                cmd.Contains("AegisX.exe", StringComparison.OrdinalIgnoreCase))
            {
                clsidRoot.DeleteSubKeyTree(clsid, throwOnMissingSubKey: false);
            }
        }
        catch
        {
        }
    }

    public void Initialize()
    {
        if (_isShuttingDown || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _uiDispatcher ??= Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();

        if (Interlocked.Exchange(ref _initialized, 1) != 0)
        {
            return;
        }

        try
        {
            _cachedPngLogoUri = PrepareUnpackagedIdentityAndIcon();
            AegisClientLogger.Info(
                "Notifications",
                $"Initialized WinRT ToastNotificationManager pipeline (AUMID='{_effectiveAumid}', PngLogo={(_cachedPngLogoUri is not null ? _cachedPngLogoUri.LocalPath : "none")}).");
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("Notifications", "Notification identity initialization failed.", ex);
        }
    }

    public void ShowCliApprovalNotification(CliApprovalPromptDto prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);

        if (_isShuttingDown || Volatile.Read(ref _disposed) != 0 || string.IsNullOrWhiteSpace(prompt.RequestId))
        {
            return;
        }

        if (!_shownRequestIds.TryAdd(prompt.RequestId))
        {
            return;
        }

        if (_decidedRequestIds.Contains(prompt.RequestId))
        {
            return;
        }

        if (Volatile.Read(ref _initialized) == 0)
        {
            Initialize();
        }
        else
        {
            _uiDispatcher ??= Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();
        }

        _pendingPrompts[prompt.RequestId] = prompt;

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (ShouldSuppressNativeToast(out string suppressReason))
        {
            AegisClientLogger.Info("Notifications", $"Native toast suppressed ({suppressReason}); showing lightweight DND fallback for '{prompt.RequestId}'.");
            ShowDndFallbackCard(prompt);
            return;
        }

        try
        {
            ShowWinRtReminderToast(prompt);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("Notifications", $"WinRT ToastNotification show failed for '{prompt.RequestId}'; showing DND fallback.", ex);
            ShowDndFallbackCard(prompt);
        }
    }

    public void RemoveCliApprovalNotification(string requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return;
        }

        _pendingPrompts.TryRemove(requestId, out _);
        if (_activeToasts.TryRemove(requestId, out var activeToast))
        {
            DetachToastHandlers(activeToast);
        }
        CloseDndFallbackCard(requestId);

        string tag = _tagByRequestId.TryRemove(requestId, out var storedTag)
            ? storedTag
            : BuildToastTag(requestId);
        _requestIdByTag.TryRemove(tag, out _);

        if (OperatingSystem.IsWindows())
        {
            try
            {
                ToastNotificationManager.History.Remove(tag, ToastGroup, _effectiveAumid);
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("Notifications", $"Failed removing toast history entry '{tag}' ({requestId}).", ex);
            }
        }
    }

    private void ShowWinRtReminderToast(CliApprovalPromptDto prompt)
    {
        var (title, line1, line2, allowLabel, blockLabel) = FormatPromptCopy(prompt);

        string tag = BuildToastTag(prompt.RequestId);
        _tagByRequestId[prompt.RequestId] = tag;
        _requestIdByTag[tag] = prompt.RequestId;

        string escapedTitle = SecurityElement.Escape(title) ?? title;
        string escapedLine1 = SecurityElement.Escape(line1) ?? line1;
        string escapedLine2 = SecurityElement.Escape(line2) ?? line2;
        string allowArgs = SecurityElement.Escape($"action=allow;requestId={Uri.EscapeDataString(prompt.RequestId)}") ?? string.Empty;
        string blockArgs = SecurityElement.Escape($"action=block;requestId={Uri.EscapeDataString(prompt.RequestId)}") ?? string.Empty;
        string escapedAllowLabel = SecurityElement.Escape(allowLabel) ?? allowLabel;
        string escapedBlockLabel = SecurityElement.Escape(blockLabel) ?? blockLabel;

        string logoXml = string.Empty;
        if (_cachedPngLogoUri is not null && File.Exists(_cachedPngLogoUri.LocalPath))
        {
            string escapedLogo = SecurityElement.Escape(_cachedPngLogoUri.AbsoluteUri) ?? string.Empty;
            if (!string.IsNullOrEmpty(escapedLogo))
            {
                logoXml = $"\n      <image placement=\"appLogoOverride\" src=\"{escapedLogo}\" />";
            }
        }

        var toastXml = $"""
            <toast scenario="reminder">
              <visual>
                <binding template="ToastGeneric">{logoXml}
                  <text>{escapedTitle}</text>
                  <text>{escapedLine1}</text>
                  <text>{escapedLine2}</text>
                </binding>
              </visual>
              <actions>
                <action content="{escapedAllowLabel}" arguments="{allowArgs}" activationType="foreground" />
                <action content="{escapedBlockLabel}" arguments="{blockArgs}" activationType="foreground" />
              </actions>
            </toast>
            """;

        var doc = new XmlDocument();
        doc.LoadXml(toastXml);

        var toast = new ToastNotification(doc)
        {
            Tag = tag,
            Group = ToastGroup
        };

        toast.Activated += OnWinRtToastActivated;
        toast.Dismissed += OnWinRtToastDismissed;
        toast.Failed += OnWinRtToastFailed;

        _activeToasts[prompt.RequestId] = toast;

        var notifier = ToastNotificationManager.CreateToastNotifier(_effectiveAumid);
        notifier.Show(toast);

        AegisClientLogger.Info(
            "Notifications",
            $"Displayed WinRT reminder toast (AUMID='{_effectiveAumid}', Tag='{tag}', AlreadyRunning={prompt.IsAlreadyRunning}) for '{prompt.RequestId}' ({prompt.AgentName}, PID {prompt.Pid}).");
    }

    private void OnWinRtToastActivated(ToastNotification sender, object args)
    {
        try
        {
            if (_isShuttingDown || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (args is not ToastActivatedEventArgs toastArgs || string.IsNullOrWhiteSpace(toastArgs.Arguments))
            {
                // Ignore accidental clicks on the toast body.
                return;
            }

            DetachToastHandlers(sender);
            ProcessRawActivationPayload(toastArgs.Arguments, sender.Tag);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "Error handling WinRT toast activation.", ex);
        }
    }

    public void HandleExternalActivationArgs(string? rawArgs)
    {
        if (_isShuttingDown || Volatile.Read(ref _disposed) != 0 || string.IsNullOrWhiteSpace(rawArgs))
        {
            return;
        }

        try
        {
            ProcessRawActivationPayload(rawArgs, tagOverride: null);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "Error handling forwarded toast activation arguments.", ex);
        }
    }

    private void ProcessRawActivationPayload(string rawArgs, string? tagOverride)
    {
        var parsed = ParseKeyValueArguments(rawArgs);
        if (!parsed.TryGetValue("action", out var action) ||
            !parsed.TryGetValue("requestId", out var requestId) ||
            string.IsNullOrWhiteSpace(requestId))
        {
            return;
        }

        if (!TryNormalizeDecisionAction(action, out bool isAllow))
        {
            return;
        }

        if (!_decidedRequestIds.TryAdd(requestId))
        {
            return;
        }

        _pendingPrompts.TryRemove(requestId, out _);
        if (_activeToasts.TryRemove(requestId, out var activeToast))
        {
            DetachToastHandlers(activeToast);
        }
        CloseDndFallbackCard(requestId);
        string tag = _tagByRequestId.TryRemove(requestId, out var storedTag)
            ? storedTag
            : !string.IsNullOrWhiteSpace(tagOverride)
                ? tagOverride!
                : BuildToastTag(requestId);
        _requestIdByTag.TryRemove(tag, out _);

        RemoveHistoryEntrySafe(tag, requestId);

        _ = Task.Run(() =>
        {
            try
            {
                CliApprovalDecisionSubmitted?.Invoke(requestId, isAllow, "user_choice");
            }
            catch (Exception ex)
            {
                AegisClientLogger.Error("Notifications", $"Failed dispatching CLI decision for '{requestId}'.", ex);
            }
        });
    }

    private void OnWinRtToastDismissed(ToastNotification sender, ToastDismissedEventArgs args)
    {
        try
        {
            if (_isShuttingDown || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            string? requestId = null;
            if (!string.IsNullOrWhiteSpace(sender.Tag) &&
                _requestIdByTag.TryGetValue(sender.Tag, out var mappedId))
            {
                requestId = mappedId;
            }

            if (string.IsNullOrWhiteSpace(requestId))
            {
                return;
            }

            if (args.Reason == ToastDismissalReason.UserCanceled)
            {
                DetachToastHandlers(sender);
                if (!_decidedRequestIds.TryAdd(requestId))
                {
                    return;
                }

                _pendingPrompts.TryRemove(requestId, out _);
                if (_activeToasts.TryRemove(requestId, out var activeToast) && !ReferenceEquals(activeToast, sender))
                {
                    DetachToastHandlers(activeToast);
                }
                _tagByRequestId.TryRemove(requestId, out _);
                _requestIdByTag.TryRemove(sender.Tag, out _);
                CloseDndFallbackCard(requestId);
                RemoveHistoryEntrySafe(sender.Tag, requestId);

                AegisClientLogger.Info("Notifications", $"User dismissed toast '{requestId}'; submitting immediate Block (Reason='dismissed').");
                _ = Task.Run(() =>
                {
                    try
                    {
                        CliApprovalDecisionSubmitted?.Invoke(requestId, false, "dismissed");
                    }
                    catch (Exception ex)
                    {
                        AegisClientLogger.Error("Notifications", $"Failed dispatching dismissal for '{requestId}'.", ex);
                    }
                });
            }
            else if (args.Reason == ToastDismissalReason.TimedOut)
            {
                DetachToastHandlers(sender);
            }
            // Ignore ApplicationHidden; let daemon's authoritative 30s timer own TimedOut.
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "Error handling WinRT toast dismissal.", ex);
        }
    }

    private void RemoveHistoryEntrySafe(string tag, string requestId)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            ToastNotificationManager.History.Remove(tag, ToastGroup, _effectiveAumid);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Failed removing toast history entry '{tag}' ({requestId}).", ex);
        }
    }

    private static bool TryNormalizeDecisionAction(string? action, out bool isAllow)
    {
        isAllow = false;
        if (string.IsNullOrWhiteSpace(action))
        {
            return false;
        }

        var normalized = action.Trim();
        if (normalized.Equals("allow", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("allow_cli", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("yes", StringComparison.OrdinalIgnoreCase))
        {
            isAllow = true;
            return true;
        }

        if (normalized.Equals("block", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("block_cli", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("no", StringComparison.OrdinalIgnoreCase))
        {
            isAllow = false;
            return true;
        }

        return false;
    }

    private void OnWinRtToastFailed(ToastNotification sender, ToastFailedEventArgs args)
    {
        try
        {
            string? requestId = null;
            if (!string.IsNullOrWhiteSpace(sender.Tag) &&
                _requestIdByTag.TryGetValue(sender.Tag, out var mappedId))
            {
                requestId = mappedId;
            }

            AegisClientLogger.Error(
                "Notifications",
                $"WinRT toast Failed event fired (Tag='{sender.Tag}', RequestId='{requestId ?? "unknown"}', ErrorCode=0x{args.ErrorCode?.HResult ?? 0:X8}).",
                args.ErrorCode);

            if (!string.IsNullOrWhiteSpace(requestId) &&
                _pendingPrompts.TryGetValue(requestId, out var prompt))
            {
                if (_activeToasts.TryRemove(requestId, out var activeToast) && !ReferenceEquals(activeToast, sender))
                {
                    DetachToastHandlers(activeToast);
                }
                ShowDndFallbackCard(prompt);
            }
            DetachToastHandlers(sender);
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "Error handling WinRT toast Failed callback.", ex);
        }
    }

    private bool ShouldSuppressNativeToast(out string reason)
    {
        reason = string.Empty;

        try
        {
            if (SHQueryUserNotificationState(out int state) == 0 &&
                state is QunsBusy or QunsRunningD3dFullScreen or QunsPresentationMode or QunsQuietTime)
            {
                reason = $"SHQueryUserNotificationState={state}";
                return true;
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", "SHQueryUserNotificationState check failed.", ex);
        }

        try
        {
            var notifier = ToastNotificationManager.CreateToastNotifier(_effectiveAumid);
            if (notifier.Setting != NotificationSetting.Enabled)
            {
                reason = $"ToastNotifier.Setting={notifier.Setting}";
                return true;
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"ToastNotifier.Setting check failed for AUMID '{_effectiveAumid}'.", ex);
            reason = $"ToastNotifier.Error ({ex.GetType().Name})";
            return true;
        }

        return false;
    }

    private void ShowDndFallbackCard(CliApprovalPromptDto prompt)
    {
        var dispatcher = _uiDispatcher ?? App.MainWindowInstance?.DispatcherQueue;
        if (dispatcher is null || Volatile.Read(ref _disposed) != 0)
        {
            AegisClientLogger.Warn("Notifications", $"Cannot show DND fallback card for '{prompt.RequestId}' because UI DispatcherQueue is unavailable.");
            return;
        }

        if (!dispatcher.HasThreadAccess)
        {
            dispatcher.TryEnqueue(() => ShowDndFallbackCard(prompt));
            return;
        }

        if (Volatile.Read(ref _disposed) != 0 || !_pendingPrompts.ContainsKey(prompt.RequestId))
        {
            return;
        }

        if (_dndFallbacks.TryGetValue(prompt.RequestId, out var existing) && !existing.IsClosed)
        {
            return;
        }

        try
        {
            var card = new DndCliPromptWindow(
                prompt,
                FormatPromptCopy(prompt),
                onDecision: (reqId, allow, reason) =>
                {
                    if (!_decidedRequestIds.TryAdd(reqId))
                    {
                        CloseDndFallbackCard(reqId);
                        return;
                    }

                    _pendingPrompts.TryRemove(reqId, out _);
                    if (_activeToasts.TryRemove(reqId, out var activeToast))
                    {
                        DetachToastHandlers(activeToast);
                    }
                    CloseDndFallbackCard(reqId);
                    if (_tagByRequestId.TryRemove(reqId, out var dndTag))
                    {
                        _requestIdByTag.TryRemove(dndTag, out _);
                        RemoveHistoryEntrySafe(dndTag, reqId);
                    }

                    _ = Task.Run(() =>
                    {
                        try
                        {
                            CliApprovalDecisionSubmitted?.Invoke(reqId, allow, reason);
                        }
                        catch (Exception ex)
                        {
                            AegisClientLogger.Error("Notifications", $"Failed dispatching DND decision for '{reqId}'.", ex);
                        }
                    });
                });
            _dndFallbacks[prompt.RequestId] = card;
            card.ShowNoActivate();
        }
        catch (Exception ex)
        {
            AegisClientLogger.Error("Notifications", $"Failed presenting DND floating prompt card for '{prompt.RequestId}'.", ex);
        }
    }

    private void CloseDndFallbackCard(string requestId)
    {
        if (!_dndFallbacks.TryRemove(requestId, out var window))
        {
            return;
        }

        var dispatcher = _uiDispatcher ?? window.DispatcherQueue;
        if (dispatcher is not null && !dispatcher.HasThreadAccess)
        {
            dispatcher.TryEnqueue(window.CloseSafely);
            return;
        }

        window.CloseSafely();
    }

    internal static (string Title, string Body, string Subtitle, string AllowLabel, string BlockLabel) FormatPromptCopy(CliApprovalPromptDto prompt)
    {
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
        string projectOrShell = !string.IsNullOrWhiteSpace(prompt.ProjectName)
            ? prompt.ProjectName!
            : !string.IsNullOrWhiteSpace(path)
                ? path!
                : terminalLabel;

        string folderLabel = !string.IsNullOrWhiteSpace(prompt.ProjectName) && !string.IsNullOrWhiteSpace(path)
            ? $"{prompt.ProjectName} ({path})"
            : !string.IsNullOrWhiteSpace(path)
                ? path!
                : "System-Wide / No Workspace";

        if (prompt.IsAlreadyRunning)
        {
            return (
                Title: "AegisX — Agent Running",
                Body: $"{prompt.AgentName} is running in your system. Do you want to keep it running?",
                Subtitle: $"{folderLabel} · {terminalLabel}",
                AllowLabel: "Yes",
                BlockLabel: "No");
        }

        return (
            Title: "AegisX — Agent Launch Request",
            Body: $"{prompt.AgentName} wants to run in {projectOrShell}. Allow this agent?",
            Subtitle: $"{prompt.ProcessName} (PID {prompt.Pid}) · {folderLabel}",
            AllowLabel: "Allow",
            BlockLabel: "Block");
    }

    private static string BuildToastTag(string requestId)
    {
        if (requestId.Length <= 64)
        {
            return requestId;
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(requestId));
        return $"ax-{Convert.ToHexString(hash)[..48]}";
    }

    private Uri? PrepareUnpackagedIdentityAndIcon()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        _effectiveAumid = DefaultAppUserModelId;

        if (!TryGetProcessAppUserModelId(out var currentAumid) ||
            !string.Equals(currentAumid, DefaultAppUserModelId, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                int hr = SetCurrentProcessExplicitAppUserModelID(DefaultAppUserModelId);
                if (hr != 0)
                {
                    AegisClientLogger.Warn("Notifications", $"SetCurrentProcessExplicitAppUserModelID returned 0x{hr:X8}.");
                }
            }
            catch (Exception ex)
            {
                AegisClientLogger.Warn("Notifications", $"SetCurrentProcessExplicitAppUserModelID failed: {ex.Message}", ex);
            }
        }

        CleanupAllAegisCustomActivators();

        Uri? pngUri = EnsurePngLogoCached();

        try
        {
            using var aumidKey = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{_effectiveAumid}", writable: true);
            if (aumidKey is not null)
            {
                aumidKey.SetValue("DisplayName", "AegisX", RegistryValueKind.String);
                if (pngUri is not null)
                {
                    aumidKey.SetValue("IconUri", pngUri.AbsoluteUri, RegistryValueKind.String);
                }

                aumidKey.DeleteValue("CustomActivator", throwOnMissingValue: false);
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Unable to update HKCU AppUserModelId '{_effectiveAumid}' metadata.", ex);
        }

        EnsureStartMenuShortcut();
        return pngUri;
    }

    private static Uri? EnsurePngLogoCached()
    {
        try
        {
            string localStateDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AegisX");
            Directory.CreateDirectory(localStateDir);
            string pngOutPath = Path.Combine(localStateDir, "aegis-logo.png");
            string icoPath = Path.Combine(AppContext.BaseDirectory, "aegis-logo.ico");

            if (File.Exists(pngOutPath))
            {
                var pngInfo = new FileInfo(pngOutPath);
                if (pngInfo.Length > 0 && (!File.Exists(icoPath) || pngInfo.LastWriteTimeUtc >= File.GetLastWriteTimeUtc(icoPath)))
                {
                    return new Uri(pngOutPath);
                }
            }

            if (File.Exists(icoPath))
            {
                bool converted = Task.Run(async () =>
                {
                    using var icoStream = File.OpenRead(icoPath);
                    using IRandomAccessStream ras = icoStream.AsRandomAccessStream();
                    var decoder = await BitmapDecoder.CreateAsync(ras).AsTask().ConfigureAwait(false);
                    uint bestFrameIdx = 0;
                    uint bestWidth = 0;
                    uint frameCount = decoder.FrameCount;
                    for (uint i = 0; i < frameCount; i++)
                    {
                        var frame = await decoder.GetFrameAsync(i).AsTask().ConfigureAwait(false);
                        if (frame.PixelWidth >= bestWidth)
                        {
                            bestWidth = frame.PixelWidth;
                            bestFrameIdx = i;
                        }
                    }

                    var targetFrame = await decoder.GetFrameAsync(bestFrameIdx).AsTask().ConfigureAwait(false);
                    using var softwareBitmap = await targetFrame
                        .GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied)
                        .AsTask()
                        .ConfigureAwait(false);

                    using var outMem = new InMemoryRandomAccessStream();
                    var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, outMem).AsTask().ConfigureAwait(false);
                    encoder.SetSoftwareBitmap(softwareBitmap);
                    await encoder.FlushAsync().AsTask().ConfigureAwait(false);

                    outMem.Seek(0);
                    string tmpPath = pngOutPath + ".tmp";
                    using (var fs = File.Create(tmpPath))
                    using (var netStream = outMem.AsStreamForRead())
                    {
                        await netStream.CopyToAsync(fs).ConfigureAwait(false);
                    }

                    File.Move(tmpPath, pngOutPath, overwrite: true);
                    return true;
                }).GetAwaiter().GetResult();

                if (converted && File.Exists(pngOutPath) && new FileInfo(pngOutPath).Length > 0)
                {
                    return new Uri(pngOutPath);
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Failed converting aegis-logo.ico to PNG; toast logo will be omitted cleanly: {ex.Message}", ex);
        }

        return null;
    }

    private void EnsureStartMenuShortcut()
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            {
                return;
            }

            string programsDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Microsoft",
                "Windows",
                "Start Menu",
                "Programs");
            Directory.CreateDirectory(programsDir);

            string shortcutPath = Path.Combine(programsDir, "AegisX.lnk");
            string icoPath = Path.Combine(AppContext.BaseDirectory, "aegis-logo.ico");

            var link = (IShellLinkW)new CShellLink();
            try
            {
                link.SetPath(exePath);
                link.SetWorkingDirectory(Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory);
                link.SetDescription("AegisX — Developer Security Console");
                if (File.Exists(icoPath))
                {
                    link.SetIconLocation(icoPath, 0);
                }

                if (link is IPropertyStore propStore)
                {
                    var pkey = PropertyKeyAppUserModelId;
                    var pv = PropVariant.FromString(_effectiveAumid);
                    var emptyClsidKey = PropertyKeyToastActivatorClsid;
                    var emptyPv = default(PropVariant);
                    try
                    {
                        propStore.SetValue(ref pkey, ref pv);
                        propStore.SetValue(ref emptyClsidKey, ref emptyPv);
                        propStore.Commit();
                    }
                    finally
                    {
                        _ = PropVariantClear(ref pv);
                    }
                }

                if (link is IPersistFile persistFile)
                {
                    persistFile.Save(shortcutPath, true);
                }
            }
            finally
            {
                if (Marshal.IsComObject(link))
                {
                    Marshal.FinalReleaseComObject(link);
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("Notifications", $"Failed creating/updating Start Menu shortcut with AUMID '{_effectiveAumid}'.", ex);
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

    private static Dictionary<string, string> ParseKeyValueArguments(string rawArgs)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var parts = rawArgs.Split([';', '&', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var rawPart in parts)
        {
            var part = rawPart.Trim().Trim('"');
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

    public void ShutdownAndClearAll()
    {
        _isShuttingDown = true;

        foreach (var toast in _activeToasts.Values)
        {
            DetachToastHandlers(toast);
        }

        _pendingPrompts.Clear();
        _activeToasts.Clear();
        _shownRequestIds.Clear();
        _decidedRequestIds.Clear();
        _tagByRequestId.Clear();
        _requestIdByTag.Clear();

        foreach (var key in _dndFallbacks.Keys)
        {
            CloseDndFallbackCard(key);
        }

        if (OperatingSystem.IsWindows())
        {
            try
            {
                ToastNotificationManager.History.RemoveGroup(ToastGroup, _effectiveAumid);
            }
            catch
            {
            }

            try
            {
                ToastNotificationManager.History.Clear(_effectiveAumid);
            }
            catch
            {
            }

            CleanupAllAegisCustomActivators();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        ShutdownAndClearAll();
    }

    private void DetachToastHandlers(ToastNotification? toast)
    {
        if (toast is null)
        {
            return;
        }

        try { toast.Activated -= OnWinRtToastActivated; } catch { }
        try { toast.Dismissed -= OnWinRtToastDismissed; } catch { }
        try { toast.Failed -= OnWinRtToastFailed; } catch { }
    }

    /// <summary>
    /// Borderless, non-focus-stealing bottom-right floating prompt card used only when
    /// Windows Suppresses native toasts (Focus Assist / DND / fullscreen / Quiet Time).
    /// </summary>
    private sealed class DndCliPromptWindow : Window
    {
        private const int CardWidthDip = 368;
        private const int EdgeMarginDip = 14;
        private readonly string _requestId;
        private readonly Action<string, bool, string> _onDecision;
        private readonly nint _hwnd;
        private readonly Border _cardBorder;
        private readonly TextBlock _countdownText;
        private Microsoft.UI.Dispatching.DispatcherQueueTimer? _timer;
        private TrayWin32Interop.WndProcDelegate? _subclassProc;
        private nint _prevWndProc;
        private int _remainingSeconds;
        private bool _closed;

        public bool IsClosed => _closed;

        public DndCliPromptWindow(
            CliApprovalPromptDto prompt,
            (string Title, string Body, string Subtitle, string AllowLabel, string BlockLabel) copy,
            Action<string, bool, string> onDecision)
        {
            _requestId = prompt.RequestId;
            _onDecision = onDecision;
            _remainingSeconds = Math.Max(1, prompt.TimeoutSeconds > 0 ? prompt.TimeoutSeconds : 30);

            bool isDark = App.IsEffectivelyDark(App.EffectiveTheme);
            var surfaceBrush = new SolidColorBrush(isDark ? Color.FromArgb(0xFF, 0x24, 0x2B, 0x25) : Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF));
            var borderBrush = new SolidColorBrush(isDark ? Color.FromArgb(0xFF, 0x37, 0x41, 0x38) : Color.FromArgb(0xFF, 0xDD, 0xE3, 0xD9));
            var titleBrush = new SolidColorBrush(isDark ? Color.FromArgb(0xFF, 0xEA, 0xF0, 0xEA) : Color.FromArgb(0xFF, 0x1A, 0x21, 0x1B));
            var mutedBrush = new SolidColorBrush(isDark ? Color.FromArgb(0xFF, 0xA6, 0xB3, 0xA7) : Color.FromArgb(0xFF, 0x57, 0x64, 0x59));
            var allowBg = new SolidColorBrush(isDark ? Color.FromArgb(0xFF, 0x2E, 0x7D, 0x5B) : Color.FromArgb(0xFF, 0x1F, 0x6F, 0x4E));
            var blockBg = new SolidColorBrush(isDark ? Color.FromArgb(0xFF, 0x8F, 0x2D, 0x2D) : Color.FromArgb(0xFF, 0xC6, 0x28, 0x28));
            var whiteBrush = new SolidColorBrush(Colors.White);

            var titleBlock = new TextBlock
            {
                Text = copy.Title,
                FontSize = 13,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                Foreground = titleBrush,
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            _countdownText = new TextBlock
            {
                Text = $"{_remainingSeconds}s",
                FontSize = 11,
                Foreground = mutedBrush,
                VerticalAlignment = VerticalAlignment.Center
            };

            var closeBtn = new Button
            {
                Content = "\uE711",
                FontFamily = new FontFamily("Segoe MDL2 Assets"),
                FontSize = 10,
                Width = 24,
                Height = 24,
                Padding = new Thickness(0),
                Background = new SolidColorBrush(Colors.Transparent),
                BorderThickness = new Thickness(0),
                Foreground = mutedBrush
            };
            closeBtn.Click += (_, _) => SubmitAndClose(allow: false, "dismissed");

            var headerGrid = new Grid { ColumnSpacing = 8 };
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(titleBlock, 0);
            Grid.SetColumn(_countdownText, 1);
            Grid.SetColumn(closeBtn, 2);
            headerGrid.Children.Add(titleBlock);
            headerGrid.Children.Add(_countdownText);
            headerGrid.Children.Add(closeBtn);

            var bodyBlock = new TextBlock
            {
                Text = copy.Body,
                FontSize = 12,
                Foreground = titleBrush,
                TextWrapping = TextWrapping.Wrap
            };

            var subtitleBlock = new TextBlock
            {
                Text = copy.Subtitle,
                FontSize = 11,
                Foreground = mutedBrush,
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var allowBtn = new Button
            {
                Content = copy.AllowLabel,
                Background = allowBg,
                Foreground = whiteBrush,
                BorderThickness = new Thickness(0),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 5, 14, 5),
                FontSize = 12,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
            };
            allowBtn.Click += (_, _) => SubmitAndClose(allow: true, "user_allowed");

            var blockBtn = new Button
            {
                Content = copy.BlockLabel,
                Background = blockBg,
                Foreground = whiteBrush,
                BorderThickness = new Thickness(0),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 5, 14, 5),
                FontSize = 12,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
            };
            blockBtn.Click += (_, _) => SubmitAndClose(allow: false, "user_denied");

            var actionsPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Spacing = 8,
                Margin = new Thickness(0, 4, 0, 0)
            };
            actionsPanel.Children.Add(blockBtn);
            actionsPanel.Children.Add(allowBtn);

            var contentStack = new StackPanel { Spacing = 6 };
            contentStack.Children.Add(headerGrid);
            contentStack.Children.Add(bodyBlock);
            contentStack.Children.Add(subtitleBlock);
            contentStack.Children.Add(actionsPanel);

            _cardBorder = new Border
            {
                Background = surfaceBrush,
                BorderBrush = borderBrush,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(14, 12, 14, 12),
                Child = contentStack
            };

            var root = new Grid
            {
                RequestedTheme = isDark ? ElementTheme.Dark : ElementTheme.Light,
                Background = surfaceBrush,
                Children = { _cardBorder }
            };
            Content = root;

            TrayWin32Interop.ConfigureBorderlessToolWindow(this, _cardBorder, "DndPrompt", out _hwnd);
            if (_hwnd != nint.Zero)
            {
                _subclassProc = SubclassWndProc;
                _prevWndProc = TrayWin32Interop.SetWindowLongPtrW(
                    _hwnd,
                    TrayWin32Interop.GwlpWndProc,
                    Marshal.GetFunctionPointerForDelegate(_subclassProc));
            }

            Closed += (_, _) => Cleanup();
        }

        public void ShowNoActivate()
        {
            if (_closed || _hwnd == nint.Zero)
            {
                return;
            }

            double scale = TrayWin32Interop.GetDpiScale(_hwnd);
            if (Content is FrameworkElement fe)
            {
                fe.UpdateLayout();
                _cardBorder.Measure(new Size(CardWidthDip, double.PositiveInfinity));
            }

            double desiredH = double.IsFinite(_cardBorder.DesiredSize.Height) && _cardBorder.DesiredSize.Height > 0
                ? _cardBorder.DesiredSize.Height
                : 132.0;

            int wPx = (int)Math.Ceiling(CardWidthDip * scale);
            int hPx = Math.Max((int)Math.Ceiling(desiredH * scale), 100);
            int marginPx = (int)Math.Ceiling(EdgeMarginDip * scale);

            TrayWin32Interop.GetCursorPos(out var pt);
            TrayWin32Interop.GetMonitorBounds(pt, out _, out var work);
            int x = Math.Max(work.Left + marginPx, work.Right - wPx - marginPx);
            int y = Math.Max(work.Top + marginPx, work.Bottom - hPx - marginPx);

            AppWindow.MoveAndResize(new RectInt32(x, y, wPx, hPx));
            AppWindow.Show(false);
            _ = TrayWin32Interop.SetWindowPos(
                _hwnd,
                TrayWin32Interop.HwndTopMost,
                0, 0, 0, 0,
                TrayWin32Interop.SwpNoMove | TrayWin32Interop.SwpNoSize | TrayWin32Interop.SwpNoActivate | TrayWin32Interop.SwpShowWindow);

            _timer = DispatcherQueue.CreateTimer();
            _timer.Interval = TimeSpan.FromSeconds(1);
            _timer.IsRepeating = true;
            _timer.Tick += OnCountdownTick;
            _timer.Start();
        }

        public void CloseSafely()
        {
            if (_closed)
            {
                return;
            }

            Cleanup();
            try { Close(); } catch { }
        }

        private void OnCountdownTick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args)
        {
            if (_closed)
            {
                sender.Stop();
                return;
            }

            _remainingSeconds = Math.Max(0, _remainingSeconds - 1);
            _countdownText.Text = $"{_remainingSeconds}s";
            if (_remainingSeconds <= 0)
            {
                sender.Stop();
            }
        }

        private void SubmitAndClose(bool allow, string reason)
        {
            if (_closed)
            {
                return;
            }

            CloseSafely();
            _onDecision(_requestId, allow, reason);
        }

        private nint SubclassWndProc(nint hWnd, uint msg, nuint wParam, nint lParam)
        {
            if (!_closed && msg == TrayWin32Interop.WmMouseActivate)
            {
                return TrayWin32Interop.MaNoActivate;
            }

            nint prev = _prevWndProc;
            return prev != nint.Zero
                ? TrayWin32Interop.CallWindowProcW(prev, hWnd, msg, wParam, lParam)
                : TrayWin32Interop.DefWindowProcW(hWnd, msg, wParam, lParam);
        }

        private void Cleanup()
        {
            _closed = true;
            if (_timer is not null)
            {
                _timer.Stop();
                _timer.Tick -= OnCountdownTick;
                _timer = null;
            }

            if (_hwnd != nint.Zero && _prevWndProc != nint.Zero)
            {
                _ = TrayWin32Interop.SetWindowLongPtrW(_hwnd, TrayWin32Interop.GwlpWndProc, _prevWndProc);
                _prevWndProc = nint.Zero;
            }
            _subclassProc = null;
        }
    }

    private static readonly PropertyKey PropertyKeyAppUserModelId = new()
    {
        fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),
        pid = 5
    };

    private static readonly PropertyKey PropertyKeyToastActivatorClsid = new()
    {
        fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),
        pid = 26
    };

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PropertyKey
    {
        public Guid fmtid;
        public uint pid;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct PropVariant
    {
        [FieldOffset(0)] public ushort vt;
        [FieldOffset(8)] public IntPtr pointerValue;

        public static PropVariant FromString(string value) => new()
        {
            vt = 31, // VT_LPWSTR
            pointerValue = Marshal.StringToCoTaskMemUni(value)
        };
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class CShellLink
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
    private interface IPropertyStore
    {
        uint GetCount(out uint cProps);
        uint GetAt(uint iProp, out PropertyKey pkey);
        uint GetValue(ref PropertyKey key, out PropVariant pv);
        uint SetValue(ref PropertyKey key, ref PropVariant pv);
        uint Commit();
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010b-0000-0000-C000-000000000046")]
    private interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        [PreserveSig]
        int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string appId);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetCurrentProcessExplicitAppUserModelID(out IntPtr appId);

    [DllImport("shell32.dll")]
    private static extern int SHQueryUserNotificationState(out int pquns);

    [DllImport("ole32.dll")]
    private static extern int PropVariantClear(ref PropVariant pvar);
}
