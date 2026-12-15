using System.Buffers;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AegisX.Daemon.Services;

namespace AegisX.Daemon.Native;

/// <summary>
/// Safely inspects open disk directory handles owned by a target PID via
/// <c>NtQuerySystemInformation(SystemExtendedHandleInformation)</c> + <c>GetFileType == FILE_TYPE_DISK</c>
/// + <c>GetFinalPathNameByHandleW</c>, strictly skipping pipes/devices so handles never block.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class OpenDirectoryHandleReader
{
    private const int SystemExtendedHandleInformationClass = 64;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const uint ProcessDupHandle = 0x0040;
    private const uint DuplicateSameAccess = 0x00000002;
    private const uint FileTypeDisk = 1;
    private const uint VolumeNameDos = 0x0;
    private const int MaxInspectedDiskHandles = 128;
    private const int DefaultHandleBudgetMs = 25;

    public static IReadOnlyList<string> GetOpenDirectoriesForProcessTreeSafe(
        IEnumerable<int> pids,
        int budgetMs = DefaultHandleBudgetMs)
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        var sw = Stopwatch.StartNew();
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int procCount = 0;

        foreach (int pid in pids)
        {
            if (procCount >= 6 || sw.ElapsedMilliseconds >= budgetMs)
            {
                break;
            }

            if (pid <= 4 || pid == Environment.ProcessId)
            {
                continue;
            }

            procCount++;
            foreach (var dir in GetOpenDirectoriesSafe(pid, Math.Max(1, budgetMs - (int)sw.ElapsedMilliseconds)))
            {
                dirs.Add(dir);
            }
        }

        return dirs.ToList();
    }

    public static IReadOnlyList<string> GetOpenDirectoriesSafe(int pid, int budgetMs = DefaultHandleBudgetMs)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4 || pid == Environment.ProcessId)
        {
            return [];
        }

        var sw = Stopwatch.StartNew();
        IntPtr targetProc = IntPtr.Zero;
        try
        {
            targetProc = OpenProcess(ProcessDupHandle, bInheritHandle: false, unchecked((uint)pid));
            if (targetProc == IntPtr.Zero)
            {
                return [];
            }

            if (!TryQueryExtendedHandles(out var handles, pid))
            {
                return [];
            }

            IntPtr currentProc = GetCurrentProcess();
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pathBuf = ArrayPool<char>.Shared.Rent(1024);
            try
            {
                int inspected = 0;

                foreach (IntPtr handleVal in handles)
                {
                    if (inspected >= MaxInspectedDiskHandles || sw.ElapsedMilliseconds >= budgetMs)
                    {
                        break;
                    }

                    IntPtr dup = IntPtr.Zero;
                    try
                    {
                        if (!DuplicateHandle(
                                targetProc,
                                handleVal,
                                currentProc,
                                out dup,
                                dwDesiredAccess: 0,
                                bInheritHandle: false,
                                dwOptions: DuplicateSameAccess) ||
                            dup == IntPtr.Zero)
                        {
                            continue;
                        }

                        // Strictly check FILE_TYPE_DISK before querying path to avoid synchronous Named Pipe (FILE_TYPE_PIPE) deadlocks.
                        if (GetFileType(dup) != FileTypeDisk)
                        {
                            continue;
                        }

                        inspected++;
                        uint chars = GetFinalPathNameByHandleW(dup, pathBuf, (uint)pathBuf.Length, VolumeNameDos);
                        if (chars == 0 || chars >= pathBuf.Length)
                        {
                            continue;
                        }

                        var raw = new string(pathBuf, 0, (int)chars);
                        var normalized = StripExtendedPrefix(raw);
                        if (!string.IsNullOrWhiteSpace(normalized) && Directory.Exists(normalized))
                        {
                            dirs.Add(normalized.Length > 3 ? normalized.TrimEnd('\\', '/') : normalized);
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        if (dup != IntPtr.Zero)
                        {
                            CloseHandle(dup);
                        }
                    }
                }
            }
            finally
            {
                ArrayPool<char>.Shared.Return(pathBuf);
            }

            return dirs.ToList();
        }
        catch
        {
            return [];
        }
        finally
        {
            if (targetProc != IntPtr.Zero)
            {
                CloseHandle(targetProc);
            }
        }
    }

    private static bool TryQueryExtendedHandles(out List<IntPtr> targetHandles, int pid)
    {
        targetHandles = [];
        int bufferSize = 512 * 1024;

        for (int attempt = 0; attempt < 5; attempt++)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                int status = NtQuerySystemInformation(SystemExtendedHandleInformationClass, buffer, bufferSize, out int returnLength);
                if (status == StatusInfoLengthMismatch)
                {
                    bufferSize = Math.Max(bufferSize * 2, returnLength + 65536);
                    continue;
                }

                if (status != 0)
                {
                    return false;
                }

                long count = IntPtr.Size == 8 ? Marshal.ReadInt64(buffer) : Marshal.ReadInt32(buffer);
                if (count <= 0)
                {
                    return true;
                }

                int entrySize = Marshal.SizeOf<SystemHandleTableEntryInfoEx>();
                IntPtr entryPtr = buffer + (2 * IntPtr.Size);
                long maxSafeEntries = Math.Min(count, (bufferSize - (2 * IntPtr.Size)) / entrySize);
                ulong targetPid = unchecked((ulong)(uint)pid);

                for (long i = 0; i < maxSafeEntries; i++)
                {
                    var entry = Marshal.PtrToStructure<SystemHandleTableEntryInfoEx>(entryPtr);
                    entryPtr += entrySize;

                    if (entry.UniqueProcessId.ToUInt64() == targetPid && entry.HandleValue != UIntPtr.Zero)
                    {
                        targetHandles.Add(new IntPtr(unchecked((long)entry.HandleValue.ToUInt64())));
                    }
                }

                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        return false;
    }

    private static string StripExtendedPrefix(string fullName)
    {
        if (fullName.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + fullName[@"\\?\UNC\".Length..];
        }

        if (fullName.Length >= 6 &&
            fullName.StartsWith(@"\\?\", StringComparison.Ordinal) &&
            char.IsLetter(fullName[4]) &&
            fullName[5] == ':')
        {
            return fullName[4..];
        }

        return fullName;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        IntPtr systemInformation,
        int systemInformationLength,
        out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateHandle(
        IntPtr hSourceProcessHandle,
        IntPtr hSourceHandle,
        IntPtr hTargetProcessHandle,
        out IntPtr lpTargetHandle,
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwOptions);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(IntPtr hFile);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        IntPtr hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemHandleTableEntryInfoEx
    {
        public IntPtr Object;
        public UIntPtr UniqueProcessId;
        public UIntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }
}
