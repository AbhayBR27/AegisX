using AegisX.Models;
using AegisX.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Windows.System;
using WinRT.Interop;

namespace AegisX.Views;

public sealed partial class RegisterFolderDialog : ContentDialog
{
    private readonly MainViewModel _viewModel;
    private bool _isSubmitting;
    private bool _isClosed;
    private bool _cancelRequested;

    public bool IsRegistered { get; private set; }
    public bool AttachGuardOnRegister { get; private set; } = true;
    public string FolderPath { get; private set; } = string.Empty;
    public string ProjectName { get; private set; } = string.Empty;

    public RegisterFolderDialog(MainViewModel viewModel)
    {
        _viewModel = viewModel;
        InitializeComponent();
        RequestedTheme = App.EffectiveTheme;
        Loaded += (_, _) =>
        {
            RequestedTheme = App.EffectiveTheme;
            SyncAttachGuardUi();
            ValidateFolderInput();
        };
        Closed += (_, _) => _isClosed = true;
        WorkspacePathBox.TextChanged += (_, _) => ValidateFolderInput();
    }

    private static string NormalizeRawPath(string? rawInput)
    {
        var trimmed = (rawInput ?? string.Empty).Trim();
        if (trimmed.Length >= 2 && trimmed.StartsWith('"') && trimmed.EndsWith('"'))
        {
            trimmed = trimmed[1..^1].Trim();
        }

        return trimmed;
    }

    private static string DeriveFolderName(string canonicalFolderPath)
    {
        var trimmed = canonicalFolderPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var leaf = Path.GetFileName(trimmed);
        if (!string.IsNullOrWhiteSpace(leaf))
        {
            return leaf;
        }

        if (trimmed.Length >= 2 && trimmed[1] == ':')
        {
            return $"Drive {char.ToUpperInvariant(trimmed[0])}";
        }

        return canonicalFolderPath;
    }

    private bool ValidateFolderInput()
    {
        if (_isClosed || WorkspacePathBox is null || InlineErrorPanel is null || InlineErrorText is null || RegisterBtn is null)
        {
            return false;
        }

        var normalized = NormalizeRawPath(WorkspacePathBox.Text);
        if (string.IsNullOrEmpty(normalized))
        {
            FolderPath = string.Empty;
            ProjectName = string.Empty;
            HideValidationError();
            RegisterBtn.IsEnabled = false;
            UpdateHierarchyNotice(null);
            return false;
        }

        if (normalized.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || !Path.IsPathRooted(normalized))
        {
            FolderPath = string.Empty;
            ProjectName = string.Empty;
            ShowValidationError("Folder doesn't exist.");
            RegisterBtn.IsEnabled = false;
            UpdateHierarchyNotice(null);
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(normalized);
        }
        catch
        {
            FolderPath = string.Empty;
            ProjectName = string.Empty;
            ShowValidationError("Folder doesn't exist.");
            RegisterBtn.IsEnabled = false;
            UpdateHierarchyNotice(null);
            return false;
        }

        if (File.Exists(fullPath))
        {
            FolderPath = string.Empty;
            ProjectName = string.Empty;
            ShowValidationError("Add a folder, not a file.");
            RegisterBtn.IsEnabled = false;
            UpdateHierarchyNotice(null);
            return false;
        }

        if (!Directory.Exists(fullPath))
        {
            FolderPath = string.Empty;
            ProjectName = string.Empty;
            ShowValidationError("Folder doesn't exist.");
            RegisterBtn.IsEnabled = false;
            UpdateHierarchyNotice(null);
            return false;
        }

        var canonical = fullPath.Length > 3 ? fullPath.TrimEnd('\\', '/') : fullPath;
        FolderPath = canonical;
        ProjectName = DeriveFolderName(canonical);
        HideValidationError();
        RegisterBtn.IsEnabled = !_isSubmitting;
        UpdateHierarchyNotice(canonical);
        return true;
    }

    private void ShowValidationError(string message)
    {
        InlineErrorText.Text = message;
        InlineErrorPanel.Visibility = Visibility.Visible;
        WorkspacePathBox.BorderBrush = App.GetThemeBrush("BlockedBrush");
    }

    private void HideValidationError()
    {
        InlineErrorText.Text = string.Empty;
        InlineErrorPanel.Visibility = Visibility.Collapsed;
        WorkspacePathBox.ClearValue(Control.BorderBrushProperty);
    }

    private void UpdateHierarchyNotice(string? validFolderPath)
    {
        if (_isClosed || HierarchyNoticeBanner is null || HierarchyNoticeTextBlock is null)
        {
            return;
        }

        if (string.IsNullOrEmpty(validFolderPath))
        {
            HierarchyNoticeTextBlock.Text = string.Empty;
            HierarchyNoticeBanner.Visibility = Visibility.Collapsed;
            return;
        }

        var guardingAncestors = WorkspacePathHierarchy.GetStrictAncestors(_viewModel.Workspaces, validFolderPath)
            .Where(a => a.IsGuardAttached)
            .ToList();

        if (guardingAncestors.Count == 0)
        {
            HierarchyNoticeTextBlock.Text = string.Empty;
            HierarchyNoticeBanner.Visibility = Visibility.Collapsed;
            return;
        }

        var chain = string.Join(" -> ", guardingAncestors.Select(a => $"'{a.Name}'"));
        HierarchyNoticeTextBlock.Text = guardingAncestors.Count == 1
            ? $"Inside guarded parent folder {chain}."
            : $"Inside guarded parent folders ({chain}).";
        HierarchyNoticeBanner.Visibility = Visibility.Visible;
    }

    private void SyncAttachGuardUi()
    {
        if (_isClosed || AttachGuardSwitch is null || AttachGuardCaption is null || AttachGuardIcon is null)
        {
            return;
        }

        bool isOn = AttachGuardSwitch.IsOn;
        AttachGuardOnRegister = isOn;
        AttachGuardCaption.Text = isOn ? "Starts with Safe preset" : "Guard off until enabled";
        AttachGuardIcon.Foreground = App.GetThemeBrush(isOn ? "AllowedBrush" : "OnSurfaceVariantBrush");
    }

    private void OnAttachGuardSwitchToggled(object sender, RoutedEventArgs e)
    {
        SyncAttachGuardUi();
    }

    private void SetSubmittingState(bool submitting)
    {
        _isSubmitting = submitting;
        if (_isClosed)
        {
            return;
        }

        BrowseFolderBtn.IsEnabled = !submitting;
        WorkspacePathBox.IsEnabled = !submitting;
        AttachGuardSwitch.IsEnabled = !submitting;
        RegisterBtn.IsEnabled = !submitting && !string.IsNullOrEmpty(FolderPath);
    }

    private void SafeHide()
    {
        if (_isClosed)
        {
            return;
        }

        _isClosed = true;
        try
        {
            Hide();
        }
        catch (Exception ex)
        {
            Services.AegisClientLogger.Warn("RegisterFolderDialog", "Failed hiding register folder dialog.", ex);
        }
    }

    private void OnBrowseFolderClick(object sender, RoutedEventArgs e)
    {
        if (_isSubmitting || _isClosed || !BrowseFolderBtn.IsEnabled)
        {
            return;
        }

        BrowseFolderBtn.IsEnabled = false;
        try
        {
            nint hwnd = App.MainWindowInstance is not null
                ? WindowNative.GetWindowHandle(App.MainWindowInstance)
                : IntPtr.Zero;

            string? selectedPath = PickFolderWithNativeDialog(hwnd, NormalizeRawPath(WorkspacePathBox.Text));
            if (_isClosed || string.IsNullOrWhiteSpace(selectedPath))
            {
                return;
            }

            WorkspacePathBox.Text = selectedPath;
            ValidateFolderInput();
        }
        catch (Exception ex)
        {
            if (!_isClosed)
            {
                ShowValidationError($"Unable to open folder picker: {ex.Message}");
            }
        }
        finally
        {
            if (!_isClosed)
            {
                BrowseFolderBtn.IsEnabled = !_isSubmitting;
            }
        }
    }

    private async System.Threading.Tasks.Task TrySubmitAsync()
    {
        if (_isSubmitting || _isClosed)
        {
            return;
        }

        if (!ValidateFolderInput())
        {
            return;
        }

        _cancelRequested = false;
        bool attachGuard = AttachGuardOnRegister;
        string folderPath = FolderPath;
        string projectName = ProjectName;

        SetSubmittingState(true);
        try
        {
            var (ok, error) = await _viewModel.TryRegisterFolderAsync(
                projectName,
                folderPath,
                string.Empty,
                attachGuard: attachGuard,
                applySafePreset: attachGuard);

            if (_cancelRequested || _isClosed)
            {
                return;
            }

            if (!ok)
            {
                ShowValidationError(error ?? "Unable to register folder.");
                return;
            }

            IsRegistered = true;
            SafeHide();
        }
        catch (Exception ex)
        {
            Services.AegisClientLogger.Warn("RegisterFolderDialog", "Failed registering workspace folder.", ex);
            if (!_cancelRequested && !_isClosed)
            {
                ShowValidationError($"Unable to register folder: {ex.Message}");
            }
        }
        finally
        {
            SetSubmittingState(false);
            if (!_isClosed && !IsRegistered && InlineErrorPanel.Visibility == Visibility.Visible)
            {
                // Keep focus on the path box after a validation/duplicate error so Enter never triggers CancelBtn.
                WorkspacePathBox.Focus(FocusState.Programmatic);
            }
        }
    }

    private async void OnRegisterClick(object sender, RoutedEventArgs e) => await TrySubmitAsync();

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        _cancelRequested = true;
        IsRegistered = false;
        SafeHide();
    }

    private async void OnDialogPreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        try
        {
            if (e.Key == VirtualKey.Enter && !_isClosed)
            {
                e.Handled = true;
                if (!_isSubmitting)
                {
                    await TrySubmitAsync();
                }
            }
            else if (e.Key == VirtualKey.Escape)
            {
                e.Handled = true;
                _cancelRequested = true;
                IsRegistered = false;
                SafeHide();
            }
        }
        catch (Exception ex)
        {
            Services.AegisClientLogger.Warn("RegisterFolderDialog", "Unhandled key handler error.", ex);
            if (!_isClosed)
            {
                ShowValidationError(ex.Message);
            }
        }
    }

    internal static string? PickFolderWithNativeDialog(nint ownerHwnd, string? initialPath)
    {
        var dialog = (IFileOpenDialog)new FileOpenDialogCoClass();
        IShellItem? initialItem = null;
        IShellItem? resultItem = null;
        nint pathPtr = IntPtr.Zero;

        try
        {
            const uint FosPickFolders = 0x00000020;
            const uint FosForceFileSystem = 0x00000040;
            const uint FosPathMustExist = 0x00000800;
            const uint FosNoChangeDir = 0x00000008;
            const uint SigdnFileSysPath = 0x80058000;
            const int ErrorCancelled = unchecked((int)0x800704C7);

            dialog.GetOptions(out uint options);
            dialog.SetOptions(options | FosPickFolders | FosForceFileSystem | FosPathMustExist | FosNoChangeDir);
            dialog.SetTitle("Select Workspace Folder");

            if (!string.IsNullOrWhiteSpace(initialPath) && Directory.Exists(initialPath))
            {
                Guid shellItemGuid = typeof(IShellItem).GUID;
                if (SHCreateItemFromParsingName(initialPath, IntPtr.Zero, ref shellItemGuid, out initialItem) == 0 &&
                    initialItem is not null)
                {
                    dialog.SetFolder(initialItem);
                }
            }

            int hr = dialog.Show(ownerHwnd);
            if (hr == ErrorCancelled)
                return null;
            if (hr != 0)
                Marshal.ThrowExceptionForHR(hr);

            dialog.GetResult(out resultItem);
            if (resultItem is null)
                return null;

            resultItem.GetDisplayName(SigdnFileSysPath, out pathPtr);
            return pathPtr == IntPtr.Zero ? null : Marshal.PtrToStringUni(pathPtr);
        }
        finally
        {
            if (pathPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(pathPtr);
            if (resultItem is not null)
                Marshal.FinalReleaseComObject(resultItem);
            if (initialItem is not null)
                Marshal.FinalReleaseComObject(initialItem);
            Marshal.FinalReleaseComObject(dialog);
        }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHCreateItemFromParsingName(
        string pszPath,
        IntPtr pbc,
        ref Guid riid,
        out IShellItem? ppv);

    [ComImport]
    [Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
    private class FileOpenDialogCoClass
    {
    }

    [ComImport]
    [Guid("d57c7288-d4ad-4768-be02-9d969532d960")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOpenDialog
    {
        [PreserveSig] int Show(IntPtr parent);
        void SetFileTypes(uint cFileTypes, IntPtr rgFilterSpec);
        void SetFileTypeIndex(uint iFileType);
        void GetFileTypeIndex(out uint piFileType);
        void Advise(IntPtr pfde, out uint pdwCookie);
        void Unadvise(uint dwCookie);
        void SetOptions(uint fos);
        void GetOptions(out uint pfos);
        void SetDefaultFolder(IShellItem psi);
        void SetFolder(IShellItem psi);
        void GetFolder(out IShellItem ppsi);
        void GetCurrentSelection(out IShellItem ppsi);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
        void GetResult(out IShellItem ppsi);
        void AddPlace(IShellItem psi, int alignment);
        void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);
        void Close(int hr);
        void SetClientGuid(ref Guid guid);
        void ClearClientData();
        void SetFilter(IntPtr pFilter);
        void GetResults(out IntPtr ppenum);
        void GetSelectedItems(out IntPtr ppsai);
    }

    [ComImport]
    [Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        void GetParent(out IShellItem ppsi);
        void GetDisplayName(uint sigdnName, out IntPtr ppszName);
        void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        void Compare(IShellItem psi, uint hint, out int piOrder);
    }
}
