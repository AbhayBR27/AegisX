using AegisX.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using System;
using System.IO;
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

    public RegisterFolderDialog(MainViewModel viewModel)
    {
        _viewModel = viewModel;
        InitializeComponent();
        RequestedTheme = App.EffectiveTheme;
        Loaded += (_, _) => RequestedTheme = App.EffectiveTheme;
        Closed += (_, _) => _isClosed = true;
    }

    private void SetSubmittingState(bool submitting)
    {
        _isSubmitting = submitting;
        if (_isClosed) return;
        RegisterBtn.IsEnabled = !submitting;
        BrowseFolderBtn.IsEnabled = !submitting;
        ProjectNameBox.IsEnabled = !submitting;
        WorkspacePathBox.IsEnabled = !submitting;
    }

    private void SafeHide()
    {
        if (_isClosed) return;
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

            string? selectedPath = PickFolderWithNativeDialog(hwnd, WorkspacePathBox.Text);
            if (_isClosed || string.IsNullOrWhiteSpace(selectedPath))
                return;

            WorkspacePathBox.Text = selectedPath;
            if (string.IsNullOrWhiteSpace(ProjectNameBox.Text))
            {
                ProjectNameBox.Text = Path.GetFileName(
                    selectedPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            }

            ErrorBanner.Visibility = Visibility.Collapsed;
        }
        catch (Exception ex)
        {
            if (!_isClosed)
            {
                ErrorTextBlock.Text = $"Unable to open folder picker: {ex.Message}";
                ErrorBanner.Visibility = Visibility.Visible;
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
        if (_isSubmitting || _isClosed) return;

        _cancelRequested = false;
        SetSubmittingState(true);
        try
        {
            var (ok, error) = await _viewModel.TryRegisterFolderAsync(
                ProjectNameBox.Text,
                WorkspacePathBox.Text,
                string.Empty);

            if (_cancelRequested || _isClosed)
            {
                return;
            }

            if (!ok)
            {
                ErrorTextBlock.Text = error ?? "Invalid workspace configuration.";
                ErrorBanner.Visibility = Visibility.Visible;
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
                ErrorTextBlock.Text = $"Unable to register folder: {ex.Message}";
                ErrorBanner.Visibility = Visibility.Visible;
            }
        }
        finally
        {
            SetSubmittingState(false);
        }
    }

    private async void OnRegisterClick(object sender, RoutedEventArgs e) => await TrySubmitAsync();

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        _cancelRequested = true;
        IsRegistered = false;
        SafeHide();
    }

    private async void OnDialogKeyDown(object sender, KeyRoutedEventArgs e)
    {
        try
        {
            if (e.Key == VirtualKey.Enter && !_isSubmitting && !_isClosed)
            {
                e.Handled = true;
                await TrySubmitAsync();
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
                ErrorTextBlock.Text = ex.Message;
                ErrorBanner.Visibility = Visibility.Visible;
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
            dialog.SetTitle("Select Workspace Folder to Guard");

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
