using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Native;

public interface IProcessExecutionController
{
    bool SuspendProcess(int pid);

    bool ResumeProcess(int pid);

    bool TerminateProcessTree(int pid, int? fallbackShellPid = null);

    bool WriteTerminalErrorAndTerminate(
        int targetPid,
        int? fallbackShellPid,
        string message,
        bool terminateAfterWrite = true);

    bool WriteTerminalErrorAndTerminate(
        int targetPid,
        IReadOnlyList<int>? childPids,
        int? fallbackShellPid,
        string message,
        bool terminateAfterWrite = true) =>
        WriteTerminalErrorAndTerminate(targetPid, fallbackShellPid, message, terminateAfterWrite);

    DateTimeOffset? GetProcessCreateTimeUtc(int pid);

    int? GetParentPid(int pid);

    bool IsProtectedProcess(int pid, string? processName = null);
}

/// <summary>
/// Safe Win32 process suspension, resumption, console error injection, and subtree termination
/// for enforcing system-wide CLI agent execution policies without disturbing interactive shells.
/// </summary>
public sealed class ProcessControlNative : IProcessExecutionController
{
    private const uint ProcessTerminate = 0x0001;
    private const uint ProcessSuspendResume = 0x0800;
    private const uint ProcessQueryLimitedInformation = 0x1000;

    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint OpenExisting = 3;
    private const uint EnableProcessedInput = 0x0001;
    private const uint EnableLineInput = 0x0002;
    private const uint EnableEchoInput = 0x0004;
    private const uint EnableQuickEditMode = 0x0040;
    private const uint EnableExtendedFlags = 0x0080;
    private const uint CookedInputMode =
        EnableProcessedInput | EnableLineInput | EnableEchoInput | EnableExtendedFlags | EnableQuickEditMode;
    private const uint EnableVirtualTerminalProcessing = 0x0004;
    private const uint Th32CsSnapProcess = 0x00000002;
    private const int ProcessBasicInformationClass = 0;

    internal const string TuiResetSequence =
        "\u001b[?2026l" +
        "\u001b[?1049l\u001b[?47l" +
        "\u001b[?1000l\u001b[?1002l\u001b[?1003l\u001b[?1004l\u001b[?1006l\u001b[?1015l\u001b[?2004l\u001b[<u\u001b[>4;0m" +
        "\u001b[r" +
        "\u001b[?25h" +
        "\u001b[0m" +
        "\r\u001b[0J";

    private static readonly IntPtr InvalidHandleValue = new(-1);

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "windowsterminal",
        "openconsole",
        "conhost",
        "pwsh",
        "powershell",
        "cmd",
        "bash",
        "sh",
        "zsh",
        "fish",
        "wsl",
        "wslhost",
        "aegisx.daemon",
        "aegisx",
        "explorer",
        "csrss",
        "wininit",
        "services",
        "lsass",
        "smss",
        "svchost",
        "dwm",
        "winlogon",
        "fontdrvhost",
        "system",
        "idle"
    };

    private readonly SemaphoreSlim _consoleLock = new(1, 1);
    private readonly ILogger<ProcessControlNative>? _logger;

    public ProcessControlNative(ILogger<ProcessControlNative>? logger = null)
    {
        _logger = logger;
    }

    public bool IsProtectedProcess(int pid, string? processName = null)
    {
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            return true;
        }

        var normalized = NormalizeProcessName(processName);
        if (string.IsNullOrEmpty(normalized))
        {
            normalized = NormalizeProcessName(TryGetProcessName(pid));
        }

        return !string.IsNullOrEmpty(normalized) && ProtectedProcessNames.Contains(normalized);
    }

    public bool SuspendProcess(int pid)
    {
        if (!OperatingSystem.IsWindows() || IsProtectedProcess(pid))
        {
            return false;
        }

        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessSuspendResume, false, (uint)pid);
            if (handle == IntPtr.Zero)
            {
                return false;
            }

            int status = NtSuspendProcess(handle);
            return status == 0;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "SuspendProcess failed for PID {Pid}.", pid);
            return false;
        }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }
    }

    public bool ResumeProcess(int pid)
    {
        if (!OperatingSystem.IsWindows() || IsProtectedProcess(pid))
        {
            return false;
        }

        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessSuspendResume, false, (uint)pid);
            if (handle == IntPtr.Zero)
            {
                return false;
            }

            int status = NtResumeProcess(handle);
            return status == 0;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "ResumeProcess failed for PID {Pid}.", pid);
            return false;
        }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }
    }

    public bool WriteTerminalErrorAndTerminate(
        int targetPid,
        int? fallbackShellPid,
        string message,
        bool terminateAfterWrite = true) =>
        WriteTerminalErrorAndTerminate(targetPid, null, fallbackShellPid, message, terminateAfterWrite);

    public bool WriteTerminalErrorAndTerminate(
        int targetPid,
        IReadOnlyList<int>? childPids,
        int? fallbackShellPid,
        string message,
        bool terminateAfterWrite = true)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        if (IsProtectedProcess(targetPid))
        {
            _logger?.LogWarning("Refused to inject/terminate protected PID {Pid}.", targetPid);
            return false;
        }

        // 1. Suspend target CLI and all non-shell child processes FIRST so the agent cannot render
        //    more TUI frames and the parent shell remains blocked (PSReadLine has not woken up yet).
        if (childPids is not null)
        {
            foreach (int childPid in childPids)
            {
                if (childPid > 4 && childPid != fallbackShellPid && !IsProtectedProcess(childPid))
                {
                    SuspendProcess(childPid);
                }
            }
        }
        SuspendProcess(targetPid);

        // 2. Attach -> restore CONIN$ + FlushConsoleInputBuffer -> reset VT + clear inline TUI -> print error -> FreeConsole().
        bool consoleWritten = TryRestoreAndWriteWithFallback(targetPid, fallbackShellPid, message);

        // 3. Terminate ONLY AFTER FreeConsole() so the interactive shell wakes onto a clean prompt line.
        if (terminateAfterWrite)
        {
            if (childPids is not null)
            {
                foreach (int childPid in childPids)
                {
                    if (childPid > 4 && childPid != fallbackShellPid && !IsProtectedProcess(childPid))
                    {
                        TerminateProcessTree(childPid, fallbackShellPid);
                    }
                }
            }
            TerminateProcessTree(targetPid, fallbackShellPid);
        }

        return consoleWritten || terminateAfterWrite;
    }

    public bool TerminateProcessTree(int pid, int? fallbackShellPid = null)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4 || IsProtectedProcess(pid))
        {
            return false;
        }

        if (fallbackShellPid.HasValue && pid == fallbackShellPid.Value)
        {
            return false;
        }

        bool terminatedAny = false;

        try
        {
            // Collect non-protected descendants bottom-up so shells/terminals are never harmed.
            var (descendants, hasProtectedDescendant) = CollectDescendantsBottomUp(pid, fallbackShellPid);
            foreach (int childPid in descendants)
            {
                if (TerminateSingleProcess(childPid, entireTree: false))
                {
                    terminatedAny = true;
                }
            }

            if (TerminateSingleProcess(pid, entireTree: !hasProtectedDescendant))
            {
                terminatedAny = true;
            }
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "TerminateProcessTree encountered an error for PID {Pid}.", pid);
        }

        return terminatedAny;
    }

    public DateTimeOffset? GetProcessCreateTimeUtc(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return null;
        }

        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
            if (handle == IntPtr.Zero)
            {
                return null;
            }

            if (GetProcessTimes(handle, out long creationFileTime, out _, out _, out _) && creationFileTime > 0)
            {
                return DateTimeOffset.FromFileTime(creationFileTime).ToUniversalTime();
            }
        }
        catch
        {
        }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }

        return null;
    }

    public int? GetParentPid(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return null;
        }

        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
            if (handle == IntPtr.Zero)
            {
                return null;
            }

            var pbi = new ProcessBasicInformation();
            int size = Marshal.SizeOf<ProcessBasicInformation>();
            int status = NtQueryInformationProcess(
                handle,
                ProcessBasicInformationClass,
                ref pbi,
                size,
                out _);

            if (status == 0)
            {
                long parent = pbi.InheritedFromUniqueProcessId.ToInt64();
                if (parent > 0 && parent <= int.MaxValue)
                {
                    return (int)parent;
                }
            }
        }
        catch
        {
        }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }

        return null;
    }

    [SupportedOSPlatform("windows")]
    private bool TryRestoreAndWriteWithFallback(int targetPid, int? fallbackShellPid, string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return false;
        }

        _consoleLock.Wait();
        try
        {
            if (NtProcessReader.TryWriteRedirectedStderrSafe(targetPid, message))
            {
                return true;
            }

            if (TryAttachRestoreAndWriteInternal(targetPid, message))
            {
                return true;
            }

            if (fallbackShellPid is > 4 && fallbackShellPid.Value != targetPid)
            {
                return TryAttachRestoreAndWriteInternal(fallbackShellPid.Value, message);
            }

            return false;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Failed writing console guardrail message for PID {Pid}.", targetPid);
            return false;
        }
        finally
        {
            _consoleLock.Release();
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryAttachRestoreAndWriteInternal(int consoleOwnerPid, string message)
    {
        if (consoleOwnerPid <= 4)
        {
            return false;
        }

        bool attached = false;
        IntPtr conIn = InvalidHandleValue;
        IntPtr conOut = InvalidHandleValue;

        try
        {
            FreeConsole();

            if (!AttachConsole((uint)consoleOwnerPid))
            {
                return false;
            }

            attached = true;

            // Restore cooked input mode on CONIN$ BEFORE writing so Ctrl+C and shell input work immediately.
            conIn = CreateFileW(
                "CONIN$",
                GenericRead | GenericWrite,
                FileShareRead | FileShareWrite,
                IntPtr.Zero,
                OpenExisting,
                0,
                IntPtr.Zero);

            if (conIn != InvalidHandleValue && conIn != IntPtr.Zero)
            {
                SetConsoleMode(conIn, CookedInputMode);
                FlushConsoleInputBuffer(conIn);
            }

            // Open CONOUT$ directly because AegisX.Daemon is launched with redirected stdout/stderr pipes,
            // so GetStdHandle(STD_OUTPUT_HANDLE) returns the pipe rather than the attached terminal buffer.
            conOut = CreateFileW(
                "CONOUT$",
                GenericRead | GenericWrite,
                FileShareRead | FileShareWrite,
                IntPtr.Zero,
                OpenExisting,
                0,
                IntPtr.Zero);

            bool canReadMode = conOut != InvalidHandleValue;
            if (!canReadMode)
            {
                conOut = CreateFileW(
                    "CONOUT$",
                    GenericWrite,
                    FileShareRead | FileShareWrite,
                    IntPtr.Zero,
                    OpenExisting,
                    0,
                    IntPtr.Zero);
            }

            if (conOut == InvalidHandleValue || conOut == IntPtr.Zero)
            {
                return false;
            }

            bool supportsVt = canReadMode &&
                              GetConsoleMode(conOut, out uint consoleMode) &&
                              (consoleMode & EnableVirtualTerminalProcessing) != 0;

            string trimmed = message.TrimEnd('\r', '\n');
            string formatted = supportsVt
                ? $"{TuiResetSequence}\u001b[1;31m{trimmed}\u001b[0m\r\n"
                : $"\r\n{trimmed}\r\n";

            return WriteConsoleString(conOut, formatted);
        }
        finally
        {
            if (conIn != InvalidHandleValue && conIn != IntPtr.Zero)
            {
                CloseHandle(conIn);
            }

            if (conOut != InvalidHandleValue && conOut != IntPtr.Zero)
            {
                CloseHandle(conOut);
            }

            if (attached)
            {
                FreeConsole();
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool WriteConsoleString(IntPtr conOutHandle, string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        int offset = 0;
        int totalLength = text.Length;
        while (offset < totalLength)
        {
            int chunkLen = Math.Min(4096, totalLength - offset);
            string chunk = text.Substring(offset, chunkLen);
            if (!WriteConsoleW(conOutHandle, chunk, (uint)chunk.Length, out uint written, IntPtr.Zero))
            {
                return false;
            }

            if (written == 0)
            {
                break;
            }

            offset += (int)written;
        }

        return offset > 0;
    }

    [SupportedOSPlatform("windows")]
    private bool TerminateSingleProcess(int pid, bool entireTree)
    {
        if (pid <= 4 || IsProtectedProcess(pid))
        {
            return false;
        }

        bool terminated = false;
        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessTerminate | ProcessQueryLimitedInformation, false, (uint)pid);
            if (handle != IntPtr.Zero && TerminateProcess(handle, 1))
            {
                terminated = true;
            }
        }
        catch
        {
        }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (!IsProtectedProcess(pid, proc.ProcessName) && !proc.HasExited)
            {
                proc.Kill(entireProcessTree: entireTree);
                terminated = true;
            }
        }
        catch
        {
        }

        return terminated;
    }

    [SupportedOSPlatform("windows")]
    private (List<int> Descendants, bool HasProtectedDescendant) CollectDescendantsBottomUp(int rootPid, int? fallbackShellPid)
    {
        var result = new List<int>();
        bool hasProtectedDescendant = false;
        var childrenMap = new Dictionary<int, List<(int Pid, string ExeName)>>();

        IntPtr snapshot = InvalidHandleValue;
        try
        {
            snapshot = CreateToolhelp32Snapshot(Th32CsSnapProcess, 0);
            if (snapshot == InvalidHandleValue || snapshot == IntPtr.Zero)
            {
                return (result, false);
            }

            var entry = new ProcessEntry32
            {
                dwSize = (uint)Marshal.SizeOf<ProcessEntry32>()
            };

            if (Process32FirstW(snapshot, ref entry))
            {
                do
                {
                    int pid = (int)entry.th32ProcessID;
                    int parentPid = (int)entry.th32ParentProcessID;
                    if (pid <= 4)
                    {
                        continue;
                    }

                    if (!childrenMap.TryGetValue(parentPid, out var list))
                    {
                        list = [];
                        childrenMap[parentPid] = list;
                    }

                    list.Add((pid, entry.szExeFile ?? string.Empty));
                }
                while (Process32NextW(snapshot, ref entry));
            }
        }
        catch
        {
            return (result, false);
        }
        finally
        {
            if (snapshot != InvalidHandleValue && snapshot != IntPtr.Zero)
            {
                CloseHandle(snapshot);
            }
        }

        // BFS to find all descendants, then emit reverse-BFS (children before parents).
        var visited = new HashSet<int> { rootPid };
        var bfsOrder = new List<int>();
        var queue = new Queue<int>();
        queue.Enqueue(rootPid);

        while (queue.Count > 0)
        {
            int current = queue.Dequeue();
            if (!childrenMap.TryGetValue(current, out var children))
            {
                continue;
            }

            foreach (var (childPid, exeName) in children)
            {
                if (!visited.Add(childPid))
                {
                    continue;
                }

                if (fallbackShellPid.HasValue && childPid == fallbackShellPid.Value)
                {
                    hasProtectedDescendant = true;
                    continue;
                }

                if (IsProtectedProcess(childPid, exeName))
                {
                    hasProtectedDescendant = true;
                    continue;
                }

                bfsOrder.Add(childPid);
                queue.Enqueue(childPid);
            }
        }

        bfsOrder.Reverse();
        result.AddRange(bfsOrder);
        return (result, hasProtectedDescendant);
    }

    private static string? TryGetProcessName(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return null;
        }
    }

    private static string NormalizeProcessName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return string.Empty;
        }

        string fileName = Path.GetFileName(name.Trim());
        return fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? fileName[..^4]
            : fileName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        [MarshalAs(UnmanagedType.LPWStr)] string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FlushConsoleInputBuffer(IntPtr hConsoleInput);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteConsoleW(
        IntPtr hConsoleOutput,
        [MarshalAs(UnmanagedType.LPWStr)] string lpBuffer,
        uint nNumberOfCharsToWrite,
        out uint lpNumberOfCharsWritten,
        IntPtr lpReserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref ProcessEntry32 lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref ProcessEntry32 lppe);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        ref ProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);
}
