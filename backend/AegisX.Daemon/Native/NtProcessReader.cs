using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace AegisX.Daemon.Native;

internal sealed record SystemProcessEntry(
    int Pid,
    int ParentPid,
    DateTimeOffset CreateTimeUtc,
    string ImageName);

internal sealed record PebProcessDetails(
    string? ImagePathName,
    string? CommandLine,
    string? WorkingDirectory,
    int? ParentPid,
    IReadOnlyDictionary<string, string> ProjectEnvVars);

internal sealed record LiveProcessLookupInfo(
    int Pid,
    int? ParentPid,
    string ProcessName,
    DateTimeOffset CreateTimeUtc);

/// <summary>
/// Native Windows NT kernel/PEB process reader supporting 64-bit native and 32-bit WoW64 processes,
/// SystemProcessInformation batch enumeration, and safe per-PID error isolation.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class NtProcessReader
{
    private const int SystemProcessInformationClass = 5;
    private const int ProcessBasicInformationClass = 0;
    private const int ProcessWow64InformationClass = 26;
    private const int ProcessCommandLineInformationClass = 60;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const uint ProcessDupHandle = 0x0040;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint ProcessQueryAndVmRead = 0x1010; // PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ
    private const uint ProcessQueryFullAndVmRead = 0x0410; // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    private const uint DuplicateSameAccess = 0x00000002;
    private const uint FileTypePipe = 0x0003;
    private const uint Th32csSnapProcess = 0x00000002;
    private const int MaxEnvironmentBytes = 64 * 1024;

    private static readonly HashSet<string> SafeAttributionEnvKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "PWD",
        "OLDPWD",
        "INIT_CWD",
        "PROJECT_ROOT",
        "WORKSPACE_FOLDER",
        "WORKSPACE_ROOT",
        "AEGISX_WORKSPACE",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "OLLAMA_HOST",
        "OPENAI_BASE_URL",
        "ANTHROPIC_BASE_URL",
        "GEMINI_API_BASE"
    };

    public static List<SystemProcessEntry> CaptureSystemProcessesSafe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        int bufferSize = 256 * 1024;
        for (int attempt = 0; attempt < 6; attempt++)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                int status = NtQuerySystemInformation(SystemProcessInformationClass, buffer, bufferSize, out int returnLength);
                if (status == StatusInfoLengthMismatch)
                {
                    bufferSize = Math.Max(bufferSize * 2, returnLength + 32768);
                    continue;
                }

                if (status != 0)
                {
                    return CaptureToolhelpFallbackSafe();
                }

                var results = new List<SystemProcessEntry>(256);
                IntPtr entryPtr = buffer;

                while (true)
                {
                    var spi = Marshal.PtrToStructure<SystemProcessInformationStruct>(entryPtr);
                    int pid = checked((int)spi.UniqueProcessId.ToInt64());
                    int ppid = checked((int)spi.InheritedFromUniqueProcessId.ToInt64());

                    string imageName = string.Empty;
                    if (spi.ImageName.Length > 0 && spi.ImageName.Buffer != IntPtr.Zero)
                    {
                        imageName = Marshal.PtrToStringUni(spi.ImageName.Buffer, spi.ImageName.Length / 2) ?? string.Empty;
                    }

                    var createUtc = DateTimeOffset.MinValue;
                    if (spi.CreateTime > 0)
                    {
                        try
                        {
                            createUtc = DateTimeOffset.FromFileTime(spi.CreateTime);
                        }
                        catch
                        {
                        }
                    }

                    results.Add(new SystemProcessEntry(pid, ppid, createUtc, imageName));

                    if (spi.NextEntryOffset == 0)
                    {
                        break;
                    }

                    entryPtr += checked((int)spi.NextEntryOffset);
                }

                return results;
            }
            catch
            {
                return CaptureToolhelpFallbackSafe();
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        return CaptureToolhelpFallbackSafe();
    }

    public static DateTimeOffset? TryGetProcessStartTimeUtcSafe(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 0)
        {
            return null;
        }

        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessQueryLimitedInformation, bInheritHandle: false, unchecked((uint)pid));
            if (handle == IntPtr.Zero)
            {
                return null;
            }

            if (GetProcessTimes(handle, out long creationFileTime, out _, out _, out _) && creationFileTime > 0)
            {
                return DateTimeOffset.FromFileTime(creationFileTime);
            }

            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }
    }

    public static PebProcessDetails ReadPebDetailsSafe(int pid, bool includeEnvironment = true)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return new PebProcessDetails(null, null, null, null, EmptyEnv());
        }

        string? imagePath = null;
        string? commandLine = null;
        string? workingDir = null;
        int? parentPid = null;
        IReadOnlyDictionary<string, string> envVars = EmptyEnv();

        IntPtr vmHandle = IntPtr.Zero;
        try
        {
            vmHandle = OpenProcess(ProcessQueryAndVmRead, bInheritHandle: false, unchecked((uint)pid));
            if (vmHandle == IntPtr.Zero)
            {
                vmHandle = OpenProcess(ProcessQueryFullAndVmRead, bInheritHandle: false, unchecked((uint)pid));
            }
            if (vmHandle != IntPtr.Zero)
            {
                TryReadPebViaVm(
                    vmHandle,
                    includeEnvironment,
                    out imagePath,
                    out commandLine,
                    out workingDir,
                    out parentPid,
                    out envVars);
            }
        }
        catch
        {
        }
        finally
        {
            if (vmHandle != IntPtr.Zero)
            {
                CloseHandle(vmHandle);
            }
        }

        if (!string.IsNullOrWhiteSpace(commandLine) && !string.IsNullOrWhiteSpace(imagePath))
        {
            return new PebProcessDetails(imagePath, commandLine, workingDir, parentPid, envVars);
        }

        IntPtr limitedHandle = IntPtr.Zero;
        IntPtr cmdBuffer = IntPtr.Zero;
        try
        {
            limitedHandle = OpenProcess(ProcessQueryLimitedInformation, bInheritHandle: false, unchecked((uint)pid));
            if (limitedHandle == IntPtr.Zero)
            {
                return new PebProcessDetails(imagePath, commandLine, workingDir, parentPid, envVars);
            }

            if (string.IsNullOrWhiteSpace(imagePath))
            {
                var pathBuf = ArrayPool<char>.Shared.Rent(1024);
                try
                {
                    int len = pathBuf.Length;
                    if (QueryFullProcessImageNameW(limitedHandle, 0, pathBuf, ref len) && len > 0)
                    {
                        imagePath = new string(pathBuf, 0, len);
                    }
                }
                finally
                {
                    ArrayPool<char>.Shared.Return(pathBuf);
                }
            }

            if (string.IsNullOrWhiteSpace(commandLine))
            {
                _ = NtQueryInformationProcess(limitedHandle, ProcessCommandLineInformationClass, IntPtr.Zero, 0, out int requiredLen);
                if (requiredLen > 0 && requiredLen <= 65536)
                {
                    cmdBuffer = Marshal.AllocHGlobal(requiredLen);
                    if (NtQueryInformationProcess(limitedHandle, ProcessCommandLineInformationClass, cmdBuffer, requiredLen, out _) == 0)
                    {
                        var us = Marshal.PtrToStructure<UnicodeString>(cmdBuffer);
                        if (us.Length > 0 && us.Buffer != IntPtr.Zero)
                        {
                            commandLine = Marshal.PtrToStringUni(us.Buffer, us.Length / 2);
                        }
                    }
                }
            }
        }
        catch
        {
        }
        finally
        {
            if (cmdBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(cmdBuffer);
            }

            if (limitedHandle != IntPtr.Zero)
            {
                CloseHandle(limitedHandle);
            }
        }

        return new PebProcessDetails(imagePath, commandLine, workingDir, parentPid, envVars);
    }

    public static string? TryReadWorkingDirectorySafe(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return null;
        }

        var details = ReadPebDetailsSafe(pid, includeEnvironment: false);
        return details.WorkingDirectory;
    }

    private static bool TryReadPebViaVm(
        IntPtr processHandle,
        bool includeEnvironment,
        out string? imagePathName,
        out string? commandLine,
        out string? workingDirectory,
        out int? parentPid,
        out IReadOnlyDictionary<string, string> envVars)
    {
        imagePathName = null;
        commandLine = null;
        workingDirectory = null;
        parentPid = null;
        envVars = EmptyEnv();

        if (IntPtr.Size != 8)
        {
            return false;
        }

        try
        {
            var pbiSize = Marshal.SizeOf<ProcessBasicInformation>();
            IntPtr pbiPtr = Marshal.AllocHGlobal(pbiSize);
            try
            {
                int status = NtQueryInformationProcess(processHandle, ProcessBasicInformationClass, pbiPtr, pbiSize, out _);
                if (status != 0)
                {
                    return false;
                }

                var pbi = Marshal.PtrToStructure<ProcessBasicInformation>(pbiPtr);
                long ppid = pbi.InheritedFromUniqueProcessId.ToInt64();
                if (ppid > 0 && ppid <= int.MaxValue)
                {
                    parentPid = (int)ppid;
                }

                // Detect 32-bit WoW64 process running under 64-bit Windows.
                IntPtr wow64PtrBuf = Marshal.AllocHGlobal(IntPtr.Size);
                try
                {
                    int wow64Status = NtQueryInformationProcess(processHandle, ProcessWow64InformationClass, wow64PtrBuf, IntPtr.Size, out _);
                    if (wow64Status == 0)
                    {
                        IntPtr wow64Peb = Marshal.ReadIntPtr(wow64PtrBuf);
                        if (wow64Peb != IntPtr.Zero)
                        {
                            return TryReadWow64Peb(
                                processHandle,
                                wow64Peb,
                                includeEnvironment,
                                out imagePathName,
                                out commandLine,
                                out workingDirectory,
                                out envVars);
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(wow64PtrBuf);
                }

                if (pbi.PebBaseAddress == IntPtr.Zero)
                {
                    return false;
                }

                // PEB64.ProcessParameters @ 0x20.
                if (!TryReadPointer64(processHandle, pbi.PebBaseAddress + 0x20, out IntPtr procParamsPtr) ||
                    procParamsPtr == IntPtr.Zero)
                {
                    return false;
                }

                // RTL_USER_PROCESS_PARAMETERS64: CurrentDirectory.DosPath @ 0x38, ImagePathName @ 0x60, CommandLine @ 0x70, Environment @ 0x80.
                workingDirectory = NormalizeDirectoryResult(TryReadRemoteUnicodeString64(processHandle, procParamsPtr + 0x38));
                imagePathName = TryReadRemoteUnicodeString64(processHandle, procParamsPtr + 0x60);
                commandLine = TryReadRemoteUnicodeString64(processHandle, procParamsPtr + 0x70);

                if (includeEnvironment &&
                    TryReadPointer64(processHandle, procParamsPtr + 0x80, out IntPtr envPtr) &&
                    envPtr != IntPtr.Zero)
                {
                    envVars = ReadRemoteSafeEnvVars(processHandle, envPtr);
                }

                return !string.IsNullOrWhiteSpace(commandLine) ||
                       !string.IsNullOrWhiteSpace(imagePathName) ||
                       !string.IsNullOrWhiteSpace(workingDirectory);
            }
            finally
            {
                Marshal.FreeHGlobal(pbiPtr);
            }
        }
        catch
        {
            return false;
        }
    }

    private static bool TryReadWow64Peb(
        IntPtr processHandle,
        IntPtr peb32Addr,
        bool includeEnvironment,
        out string? imagePathName,
        out string? commandLine,
        out string? workingDirectory,
        out IReadOnlyDictionary<string, string> envVars)
    {
        imagePathName = null;
        commandLine = null;
        workingDirectory = null;
        envVars = EmptyEnv();

        // PEB32.ProcessParameters @ 0x10.
        if (!TryReadPointer32(processHandle, peb32Addr + 0x10, out IntPtr procParams32Ptr) ||
            procParams32Ptr == IntPtr.Zero)
        {
            return false;
        }

        // RTL_USER_PROCESS_PARAMETERS32: CurrentDirectory.DosPath @ 0x24, ImagePathName @ 0x38, CommandLine @ 0x40, Environment @ 0x48.
        workingDirectory = NormalizeDirectoryResult(TryReadRemoteUnicodeString32(processHandle, procParams32Ptr + 0x24));
        imagePathName = TryReadRemoteUnicodeString32(processHandle, procParams32Ptr + 0x38);
        commandLine = TryReadRemoteUnicodeString32(processHandle, procParams32Ptr + 0x40);

        if (includeEnvironment &&
            TryReadPointer32(processHandle, procParams32Ptr + 0x48, out IntPtr envPtr) &&
            envPtr != IntPtr.Zero)
        {
            envVars = ReadRemoteSafeEnvVars(processHandle, envPtr);
        }

        return !string.IsNullOrWhiteSpace(commandLine) ||
               !string.IsNullOrWhiteSpace(imagePathName) ||
               !string.IsNullOrWhiteSpace(workingDirectory);
    }

    private static IReadOnlyDictionary<string, string> ReadRemoteSafeEnvVars(IntPtr hProcess, IntPtr envPtr)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            // Read bounded memory pages looking for UTF-16LE \0\0 block terminator.
            byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
            try
            {
                using var ms = new MemoryStream(8192);
                int totalRead = 0;

                while (totalRead < MaxEnvironmentBytes)
                {
                    int chunkLimit = Math.Min(4096, buffer.Length);
                    if (!ReadProcessMemory(hProcess, envPtr + totalRead, buffer, chunkLimit, out int chunkRead) || chunkRead <= 0)
                    {
                        break;
                    }

                    ms.Write(buffer, 0, chunkRead);
                    totalRead += chunkRead;

                    // Stop once we observe double-null UTF-16LE terminator across buffer boundary or within chunk.
                    var raw = ms.GetBuffer();
                    int len = (int)ms.Length;
                    bool terminated = false;
                    for (int i = Math.Max(0, len - chunkRead - 2); i + 3 < len; i += 2)
                    {
                        if (raw[i] == 0 && raw[i + 1] == 0 && raw[i + 2] == 0 && raw[i + 3] == 0)
                        {
                            terminated = true;
                            break;
                        }
                    }

                    if (terminated)
                    {
                        break;
                    }
                }

                if (ms.Length < 4)
                {
                    return result;
                }

                var block = Encoding.Unicode.GetString(ms.GetBuffer(), 0, (int)ms.Length);
                int offset = 0;
                while (offset < block.Length)
                {
                    int nullIdx = block.IndexOf('\0', offset);
                    if (nullIdx <= offset)
                    {
                        break;
                    }

                    var entry = block.AsSpan(offset, nullIdx - offset);
                    int eqIdx = entry.IndexOf('=');
                    if (eqIdx > 0)
                    {
                        var key = entry[..eqIdx].ToString();
                        if (SafeAttributionEnvKeys.Contains(key))
                        {
                            result[key] = entry[(eqIdx + 1)..].ToString();
                        }
                    }

                    offset = nullIdx + 1;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        catch
        {
        }

        return result;
    }

    private static string? NormalizeDirectoryResult(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir))
        {
            return null;
        }

        var trimmed = dir.Trim().Trim('\0');
        if (trimmed.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"\\" + trimmed[8..];
        }
        else if (trimmed.StartsWith(@"\??\", StringComparison.Ordinal) ||
                 trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }

        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return null;
        }

        try
        {
            trimmed = Path.GetFullPath(trimmed);
        }
        catch
        {
        }

        return trimmed.Length > 3 ? trimmed.TrimEnd('\\', '/') : trimmed;
    }

    private static bool TryReadPointer64(IntPtr hProcess, IntPtr address, out IntPtr value)
    {
        value = IntPtr.Zero;
        Span<byte> buf = stackalloc byte[8];
        if (!ReadProcessMemory(hProcess, address, ref MemoryMarshal.GetReference(buf), 8, out int bytesRead) || bytesRead != 8)
        {
            return false;
        }

        value = new IntPtr(BinaryPrimitives.ReadInt64LittleEndian(buf));
        return true;
    }

    private static bool TryReadPointer32(IntPtr hProcess, IntPtr address, out IntPtr value)
    {
        value = IntPtr.Zero;
        Span<byte> buf = stackalloc byte[4];
        if (!ReadProcessMemory(hProcess, address, ref MemoryMarshal.GetReference(buf), 4, out int bytesRead) || bytesRead != 4)
        {
            return false;
        }

        value = new IntPtr(BinaryPrimitives.ReadUInt32LittleEndian(buf));
        return true;
    }

    private static string? TryReadRemoteUnicodeString64(IntPtr hProcess, IntPtr remoteUnicodeStructAddr)
    {
        const int structSize = 16; // UNICODE_STRING64: Length(2) + MaximumLength(2) + Pad(4) + Buffer(8)
        Span<byte> raw = stackalloc byte[structSize];
        if (!ReadProcessMemory(hProcess, remoteUnicodeStructAddr, ref MemoryMarshal.GetReference(raw), structSize, out int read) || read != structSize)
        {
            return null;
        }

        ushort length = BinaryPrimitives.ReadUInt16LittleEndian(raw);
        long bufferPtr = BinaryPrimitives.ReadInt64LittleEndian(raw[8..]);
        if (length == 0 || length > 32768 || bufferPtr == 0)
        {
            return null;
        }

        byte[] chars = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            if (!ReadProcessMemory(hProcess, new IntPtr(bufferPtr), chars, length, out int charRead) || charRead != length)
            {
                return null;
            }

            return Encoding.Unicode.GetString(chars, 0, length);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chars);
        }
    }

    private static string? TryReadRemoteUnicodeString32(IntPtr hProcess, IntPtr remoteUnicodeStructAddr)
    {
        Span<byte> raw = stackalloc byte[8];
        if (!ReadProcessMemory(hProcess, remoteUnicodeStructAddr, ref MemoryMarshal.GetReference(raw), 8, out int read) || read != 8)
        {
            return null;
        }

        ushort length = BinaryPrimitives.ReadUInt16LittleEndian(raw);
        uint bufferPtr = BinaryPrimitives.ReadUInt32LittleEndian(raw[4..]);
        if (length == 0 || length > 32768 || bufferPtr == 0)
        {
            return null;
        }

        byte[] chars = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            if (!ReadProcessMemory(hProcess, new IntPtr(bufferPtr), chars, length, out int charRead) || charRead != length)
            {
                return null;
            }

            return Encoding.Unicode.GetString(chars, 0, length);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chars);
        }
    }

    private static List<SystemProcessEntry> CaptureToolhelpFallbackSafe()
    {
        var results = new List<SystemProcessEntry>(256);
        IntPtr snap = IntPtr.Zero;
        try
        {
            snap = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            {
                return results;
            }

            var entry = new ProcessEntry32 { dwSize = (uint)Marshal.SizeOf<ProcessEntry32>() };
            if (!Process32FirstW(snap, ref entry))
            {
                return results;
            }

            do
            {
                int pid = unchecked((int)entry.th32ProcessID);
                int ppid = unchecked((int)entry.th32ParentProcessID);
                var createUtc = TryGetProcessStartTimeUtcSafe(pid) ?? DateTimeOffset.MinValue;
                results.Add(new SystemProcessEntry(pid, ppid, createUtc, entry.szExeFile ?? string.Empty));
            }
            while (Process32NextW(snap, ref entry));
        }
        catch
        {
        }
        finally
        {
            if (snap != IntPtr.Zero && snap != new IntPtr(-1))
            {
                CloseHandle(snap);
            }
        }

        return results;
    }

    public static LiveProcessLookupInfo? TryReadLiveProcessAncestorInfo(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return null;
        }

        int? parentPid = null;
        string processName = string.Empty;
        DateTimeOffset createUtc = DateTimeOffset.MinValue;

        IntPtr handle = IntPtr.Zero;
        IntPtr pbiPtr = IntPtr.Zero;
        try
        {
            handle = OpenProcess(ProcessQueryLimitedInformation, bInheritHandle: false, unchecked((uint)pid));
            if (handle != IntPtr.Zero)
            {
                int pbiSize = Marshal.SizeOf<ProcessBasicInformation>();
                pbiPtr = Marshal.AllocHGlobal(pbiSize);
                if (NtQueryInformationProcess(handle, ProcessBasicInformationClass, pbiPtr, pbiSize, out _) == 0)
                {
                    var pbi = Marshal.PtrToStructure<ProcessBasicInformation>(pbiPtr);
                    long ppid = pbi.InheritedFromUniqueProcessId.ToInt64();
                    if (ppid > 0 && ppid <= int.MaxValue)
                    {
                        parentPid = (int)ppid;
                    }
                }

                var pathBuf = ArrayPool<char>.Shared.Rent(1024);
                try
                {
                    int len = pathBuf.Length;
                    if (QueryFullProcessImageNameW(handle, 0, pathBuf, ref len) && len > 0)
                    {
                        var fullImage = new string(pathBuf, 0, len);
                        processName = Path.GetFileNameWithoutExtension(fullImage);
                    }
                }
                finally
                {
                    ArrayPool<char>.Shared.Return(pathBuf);
                }

                if (GetProcessTimes(handle, out long creationFileTime, out _, out _, out _) && creationFileTime > 0)
                {
                    createUtc = DateTimeOffset.FromFileTime(creationFileTime).ToUniversalTime();
                }
            }
        }
        catch
        {
        }
        finally
        {
            if (pbiPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(pbiPtr);
            }

            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }

        if (parentPid is null || string.IsNullOrWhiteSpace(processName))
        {
            var entry = CaptureSystemProcessesSafe().FirstOrDefault(p => p.Pid == pid);
            if (entry is null)
            {
                return parentPid is not null || !string.IsNullOrWhiteSpace(processName)
                    ? new LiveProcessLookupInfo(pid, parentPid, processName, createUtc)
                    : null;
            }

            parentPid ??= entry.ParentPid > 0 ? entry.ParentPid : null;
            if (string.IsNullOrWhiteSpace(processName))
            {
                processName = Path.GetFileNameWithoutExtension(entry.ImageName);
            }

            if (createUtc == DateTimeOffset.MinValue)
            {
                createUtc = entry.CreateTimeUtc;
            }
        }

        return new LiveProcessLookupInfo(pid, parentPid, processName, createUtc);
    }

    public static bool TryWriteRedirectedStderrSafe(int targetPid, string message)
    {
        if (!OperatingSystem.IsWindows() || targetPid <= 4 || string.IsNullOrWhiteSpace(message) || IntPtr.Size != 8)
        {
            return false;
        }

        IntPtr targetHandle = IntPtr.Zero;
        IntPtr pbiPtr = IntPtr.Zero;
        IntPtr wow64Buf = IntPtr.Zero;
        IntPtr dupHandle = IntPtr.Zero;

        try
        {
            targetHandle = OpenProcess(ProcessDupHandle | ProcessQueryAndVmRead, bInheritHandle: false, unchecked((uint)targetPid));
            if (targetHandle == IntPtr.Zero)
            {
                targetHandle = OpenProcess(ProcessDupHandle | ProcessQueryFullAndVmRead, bInheritHandle: false, unchecked((uint)targetPid));
            }

            if (targetHandle == IntPtr.Zero)
            {
                return false;
            }

            int pbiSize = Marshal.SizeOf<ProcessBasicInformation>();
            pbiPtr = Marshal.AllocHGlobal(pbiSize);
            if (NtQueryInformationProcess(targetHandle, ProcessBasicInformationClass, pbiPtr, pbiSize, out _) != 0)
            {
                return false;
            }

            var pbi = Marshal.PtrToStructure<ProcessBasicInformation>(pbiPtr);
            IntPtr remoteStdErr = IntPtr.Zero;
            IntPtr remoteStdOut = IntPtr.Zero;

            wow64Buf = Marshal.AllocHGlobal(IntPtr.Size);
            bool isWow64 = NtQueryInformationProcess(targetHandle, ProcessWow64InformationClass, wow64Buf, IntPtr.Size, out _) == 0
                && Marshal.ReadIntPtr(wow64Buf) is var wow64Peb && wow64Peb != IntPtr.Zero;

            if (isWow64)
            {
                IntPtr peb32 = Marshal.ReadIntPtr(wow64Buf);
                if (TryReadPointer32(targetHandle, peb32 + 0x10, out IntPtr procParams32) && procParams32 != IntPtr.Zero)
                {
                    // RTL_USER_PROCESS_PARAMETERS32: StandardOutput @ 0x1C, StandardError @ 0x20
                    _ = TryReadPointer32(targetHandle, procParams32 + 0x1C, out remoteStdOut);
                    _ = TryReadPointer32(targetHandle, procParams32 + 0x20, out remoteStdErr);
                }
            }
            else if (pbi.PebBaseAddress != IntPtr.Zero &&
                     TryReadPointer64(targetHandle, pbi.PebBaseAddress + 0x20, out IntPtr procParams64) &&
                     procParams64 != IntPtr.Zero)
            {
                // RTL_USER_PROCESS_PARAMETERS64: StandardOutput @ 0x28, StandardError @ 0x30
                _ = TryReadPointer64(targetHandle, procParams64 + 0x28, out remoteStdOut);
                _ = TryReadPointer64(targetHandle, procParams64 + 0x30, out remoteStdErr);
            }

            IntPtr currentProc = GetCurrentProcess();
            foreach (var remoteHandle in new[] { remoteStdErr, remoteStdOut })
            {
                if (remoteHandle == IntPtr.Zero)
                {
                    continue;
                }

                if (!DuplicateHandle(targetHandle, remoteHandle, currentProc, out dupHandle, 0, false, DuplicateSameAccess) ||
                    dupHandle == IntPtr.Zero)
                {
                    dupHandle = IntPtr.Zero;
                    continue;
                }

                if (GetFileType(dupHandle) == FileTypePipe)
                {
                    var text = message.StartsWith('\n') ? message : $"\n{message.TrimEnd('\r', '\n')}\n";
                    byte[] bytes = Encoding.UTF8.GetBytes(text);
                    bool written = WriteFile(dupHandle, bytes, unchecked((uint)bytes.Length), out uint bytesWritten, IntPtr.Zero);
                    if (written && bytesWritten > 0)
                    {
                        return true;
                    }
                }

                CloseHandle(dupHandle);
                dupHandle = IntPtr.Zero;
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (dupHandle != IntPtr.Zero)
            {
                CloseHandle(dupHandle);
            }

            if (wow64Buf != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(wow64Buf);
            }

            if (pbiPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(pbiPtr);
            }

            if (targetHandle != IntPtr.Zero)
            {
                CloseHandle(targetHandle);
            }
        }
    }

    private static IReadOnlyDictionary<string, string> EmptyEnv() =>
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        IntPtr systemInformation,
        int systemInformationLength,
        out int returnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        IntPtr processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref int lpdwSize);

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
    private static extern bool ReadProcessMemory(
        IntPtr hProcess,
        IntPtr lpBaseAddress,
        [Out] byte[] lpBuffer,
        int dwSize,
        out int lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(
        IntPtr hProcess,
        IntPtr lpBaseAddress,
        ref byte lpBuffer,
        int dwSize,
        out int lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref ProcessEntry32 lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref ProcessEntry32 lppe);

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

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteFile(
        IntPtr hFile,
        byte[] lpBuffer,
        uint nNumberOfBytesToWrite,
        out uint lpNumberOfBytesWritten,
        IntPtr lpOverlapped);

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessInformationStruct
    {
        public uint NextEntryOffset;
        public uint NumberOfThreads;
        public long WorkingSetPrivateSize;
        public uint HardFaultCount;
        public uint NumberOfThreadsHighWatermark;
        public ulong CycleTime;
        public long CreateTime;
        public long UserTime;
        public long KernelTime;
        public UnicodeString ImageName;
        public int BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public UIntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }
}
