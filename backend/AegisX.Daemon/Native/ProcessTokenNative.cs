using System.Runtime.InteropServices;
using AegisX.Daemon.Contracts;

namespace AegisX.Daemon.Native;

/// <summary>
/// Inspects Windows process access tokens using non-admin Win32 APIs to verify whether a
/// process is running inside a restricted token sandbox (<c>IsTokenRestricted</c>).
/// </summary>
public sealed class ProcessTokenNative : IProcessTokenInspector
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;

    public bool IsProcessTokenRestricted(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return false;
        }

        nint hProcess = nint.Zero;
        nint hToken = nint.Zero;
        try
        {
            hProcess = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
            if (hProcess == nint.Zero)
            {
                return false;
            }

            if (!OpenProcessToken(hProcess, TokenQuery, out hToken) || hToken == nint.Zero)
            {
                return false;
            }

            return IsTokenRestricted(hToken);
        }
        catch
        {
            return false;
        }
        finally
        {
            if (hToken != nint.Zero)
            {
                CloseHandle(hToken);
            }

            if (hProcess != nint.Zero)
            {
                CloseHandle(hProcess);
            }
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        nint ProcessHandle,
        uint DesiredAccess,
        out nint TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsTokenRestricted(nint TokenHandle);
}
