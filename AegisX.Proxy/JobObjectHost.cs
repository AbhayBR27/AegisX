using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AegisX.Proxy;

/// <summary>
/// Manages a Windows Job Object configured with <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c>,
/// bounded active process limit, and strict UI restrictions so wrapped MCP servers terminate
/// automatically when the host exits and cannot escape via fork bombs or clipboard/UI shatter attacks.
/// </summary>
public sealed class JobObjectHost : IDisposable
{
    private const int JobObjectBasicUiRestrictions = 4;
    private const int JobObjectExtendedLimitInformation = 9;

    private const uint JobObjectLimitActiveProcess = 0x00000008;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;

    private const uint JobObjectUiLimitHandles = 0x00000001;
    private const uint JobObjectUiLimitReadClipboard = 0x00000002;
    private const uint JobObjectUiLimitWriteClipboard = 0x00000004;
    private const uint JobObjectUiLimitSystemParameters = 0x00000008;
    private const uint JobObjectUiLimitDesktop = 0x00000020;
    private const uint JobObjectUiLimitExitWindows = 0x00000080;

    private const uint DefaultUiRestrictionsMask =
        JobObjectUiLimitHandles |
        JobObjectUiLimitReadClipboard |
        JobObjectUiLimitWriteClipboard |
        JobObjectUiLimitSystemParameters |
        JobObjectUiLimitDesktop |
        JobObjectUiLimitExitWindows;

    private readonly object _sync = new();
    private IntPtr _jobHandle;
    private bool _disposed;

    public JobObjectHost(
        string? jobName = null,
        int maxActiveProcesses = ProxyOptions.DefaultMaxActiveProcesses,
        bool applyUiRestrictions = true)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("JobObjectHost requires Windows.");
        }

        _jobHandle = CreateJobObject(IntPtr.Zero, jobName);
        if (_jobHandle == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create Windows Job Object.");
        }

        int cappedProcessLimit = Math.Max(1, maxActiveProcesses);
        uint length = (uint)Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();

        var combinedInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JobObjectLimitKillOnJobClose | JobObjectLimitActiveProcess,
                ActiveProcessLimit = unchecked((uint)cappedProcessLimit)
            }
        };

        if (SetInformationJobObject(_jobHandle, JobObjectExtendedLimitInformation, ref combinedInfo, length))
        {
            ActiveProcessLimitApplied = true;
        }
        else
        {
            int combinedErr = Marshal.GetLastWin32Error();
            var baselineInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            {
                BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
                {
                    LimitFlags = JobObjectLimitKillOnJobClose
                }
            };

            if (!SetInformationJobObject(_jobHandle, JobObjectExtendedLimitInformation, ref baselineInfo, length))
            {
                int error = Marshal.GetLastWin32Error();
                CloseHandle(_jobHandle);
                _jobHandle = IntPtr.Zero;
                throw new Win32Exception(error, "Failed to configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE on Job Object.");
            }

            NonFatalWarning = $"ActiveProcessLimit ({cappedProcessLimit}) could not be enforced (Win32 error {combinedErr}).";
        }

        if (applyUiRestrictions)
        {
            try
            {
                var uiRestrictions = new JOBOBJECT_BASIC_UI_RESTRICTIONS
                {
                    UIRestrictionsClass = DefaultUiRestrictionsMask
                };
                if (SetInformationJobObject(_jobHandle, JobObjectBasicUiRestrictions, ref uiRestrictions, (uint)Marshal.SizeOf<JOBOBJECT_BASIC_UI_RESTRICTIONS>()))
                {
                    UiRestrictionsApplied = true;
                }
                else
                {
                    int uiErr = Marshal.GetLastWin32Error();
                    NonFatalWarning = string.IsNullOrEmpty(NonFatalWarning)
                        ? $"UI restrictions could not be enforced (Win32 error {uiErr})."
                        : $"{NonFatalWarning} UI restrictions Win32 error {uiErr}.";
                }
            }
            catch (Exception ex)
            {
                NonFatalWarning = string.IsNullOrEmpty(NonFatalWarning) ? ex.Message : $"{NonFatalWarning} {ex.Message}";
            }
        }
    }

    public bool ActiveProcessLimitApplied { get; }
    public bool UiRestrictionsApplied { get; }
    public string? NonFatalWarning { get; }

    public bool IsDisposed
    {
        get
        {
            lock (_sync)
            {
                return _disposed;
            }
        }
    }

    public void AssignProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        AssignProcess(process.Handle);
    }

    public void AssignProcess(IntPtr processHandle)
    {
        if (processHandle == IntPtr.Zero)
        {
            throw new ArgumentException("Process handle cannot be zero.", nameof(processHandle));
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (!AssignProcessToJobObject(_jobHandle, processHandle))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to assign process to Windows Job Object.");
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_jobHandle != IntPtr.Zero)
            {
                CloseHandle(_jobHandle);
                _jobHandle = IntPtr.Zero;
            }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInfoClass,
        ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInfoClass,
        ref JOBOBJECT_BASIC_UI_RESTRICTIONS lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_UI_RESTRICTIONS
    {
        public uint UIRestrictionsClass;
    }
}
