using System.Runtime.InteropServices;

namespace AegisX.Daemon.Native;

public sealed record ProcessMitigationReport(
    bool ImageLoadPolicyApplied,
    bool ExtensionPointDisableApplied,
    string? Warning);

/// <summary>
/// Applies zero-overhead Windows process exploit mitigations once at daemon startup via
/// <c>SetProcessMitigationPolicy</c> to harden against remote/low-integrity DLL loads
/// and legacy AppInit_DLLs / hook extension-point injection.
/// </summary>
public static class ProcessMitigationNative
{
    private const int ProcessExtensionPointDisablePolicy = 6;
    private const int ProcessImageLoadPolicy = 10;

    // Bit 0: NoRemoteImages | Bit 1: NoLowMandatoryLabelImages | Bit 2: PreferSystem32Images
    private const uint ImageLoadFlags = 0x1u | 0x2u | 0x4u;
    // Bit 0: DisableExtensionPoints
    private const uint ExtensionPointDisableFlags = 0x1u;

    public static ProcessMitigationReport ApplyDaemonStartupMitigations()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new ProcessMitigationReport(false, false, "Process mitigation policies require Windows.");
        }

        bool imageLoadApplied = false;
        bool extDisableApplied = false;
        var warnings = new List<string>();

        try
        {
            uint flags = ImageLoadFlags;
            if (SetProcessMitigationPolicy(ProcessImageLoadPolicy, ref flags, sizeof(uint)))
            {
                imageLoadApplied = true;
            }
            else
            {
                warnings.Add($"ProcessImageLoadPolicy returned Win32 error {Marshal.GetLastWin32Error()}.");
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"ProcessImageLoadPolicy failed: {ex.Message}");
        }

        try
        {
            uint flags = ExtensionPointDisableFlags;
            if (SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, ref flags, sizeof(uint)))
            {
                extDisableApplied = true;
            }
            else
            {
                warnings.Add($"ProcessExtensionPointDisablePolicy returned Win32 error {Marshal.GetLastWin32Error()}.");
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"ProcessExtensionPointDisablePolicy failed: {ex.Message}");
        }

        return new ProcessMitigationReport(
            imageLoadApplied,
            extDisableApplied,
            warnings.Count == 0 ? null : string.Join(" ", warnings));
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessMitigationPolicy(
        int MitigationPolicy,
        ref uint lpBuffer,
        nuint dwLength);
}
