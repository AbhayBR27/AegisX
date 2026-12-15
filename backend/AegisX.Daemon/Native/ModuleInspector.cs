using System.Buffers;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AegisX.Daemon.Native;

/// <summary>
/// Inspects loaded native DLLs in running processes via <c>EnumProcessModulesEx</c>
/// to detect embedded local AI inference engines (llama.cpp, ggml, ONNX Runtime, PyTorch CPU).
/// Never throws on protected processes or 32/64-bit access restrictions.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class ModuleInspector
{
    private const uint ProcessQueryAndVmRead = 0x0410;
    private const uint ListModulesAll = 0x03;
    private const int MaxInspectedModules = 512;

    private static readonly (string ModuleFragment, string RuntimeLabel)[] KnownAiModules =
    [
        ("llama.dll", "llama.cpp"),
        ("ggml", "llama.cpp"),
        ("onnxruntime", "ONNX Runtime"),
        ("torch_cpu.dll", "PyTorch Inference"),
        ("torch_cuda.dll", "PyTorch CUDA"),
        ("libollama", "Ollama")
    ];

    public static IReadOnlyList<string> DetectAiInferenceModulesSafe(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return [];
        }

        IntPtr handle = IntPtr.Zero;
        IntPtr[]? modules = null;
        char[]? pathBuf = null;
        try
        {
            handle = OpenProcess(ProcessQueryAndVmRead, bInheritHandle: false, unchecked((uint)pid));
            if (handle == IntPtr.Zero)
            {
                return [];
            }

            modules = ArrayPool<IntPtr>.Shared.Rent(MaxInspectedModules);
            int bytesAvailable = MaxInspectedModules * IntPtr.Size;
            if (!EnumProcessModulesEx(handle, modules, bytesAvailable, out int bytesNeeded, ListModulesAll))
            {
                return [];
            }

            int count = Math.Min(MaxInspectedModules, bytesNeeded / IntPtr.Size);
            if (count <= 0)
            {
                return [];
            }

            var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            pathBuf = ArrayPool<char>.Shared.Rent(512);

            for (int i = 0; i < count; i++)
            {
                if (modules[i] == IntPtr.Zero)
                {
                    continue;
                }

                uint charsWritten = GetModuleFileNameExW(handle, modules[i], pathBuf, pathBuf.Length);
                if (charsWritten == 0)
                {
                    continue;
                }

                var fileName = Path.GetFileName(new string(pathBuf, 0, (int)Math.Min(charsWritten, (uint)pathBuf.Length)));
                if (string.IsNullOrWhiteSpace(fileName))
                {
                    continue;
                }

                foreach (var (fragment, runtime) in KnownAiModules)
                {
                    if (fileName.Contains(fragment, StringComparison.OrdinalIgnoreCase))
                    {
                        found.Add(runtime);
                    }
                }
            }

            return found.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }
        catch
        {
            return [];
        }
        finally
        {
            if (pathBuf is not null)
            {
                ArrayPool<char>.Shared.Return(pathBuf);
            }

            if (modules is not null)
            {
                ArrayPool<IntPtr>.Shared.Return(modules);
            }

            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumProcessModulesEx(
        IntPtr hProcess,
        [Out] IntPtr[] lphModule,
        int cb,
        out int lpcbNeeded,
        uint dwFilterFlag);

    [DllImport("psapi.dll", EntryPoint = "GetModuleFileNameExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetModuleFileNameExW(
        IntPtr hProcess,
        IntPtr hModule,
        [Out] char[] lpFilename,
        int nSize);
}
