using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace AegisX.LaunchShim;

internal readonly record struct ShimInvocation(
    string Target,
    string[] TargetArgs,
    bool IsExplicitExec);

internal readonly record struct SpawnCommand(
    string? ApplicationName,
    string CommandLine);

internal static class RestrictedTokenRunner
{
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;

    private const int TokenUserInfoClass = 1;
    private const int TokenGroupsInfoClass = 2;

    private const uint SeGroupEnabled = 0x00000004;
    private const uint SeGroupUseForDenyOnly = 0x00000010;
    private const uint SeGroupIntegrity = 0x00000020;
    private const uint SeGroupIntegrityEnabled = 0x00000040;
    private const uint SeGroupLogonId = 0xC0000000;

    private const int ErrorInsufficientBuffer = 122;
    private const uint InfiniteWait = 0xFFFFFFFF;

    private static readonly string[] DefaultPathExtensions = [".COM", ".EXE", ".BAT", ".CMD", ".PS1"];

    public static int Run(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("[AegisX.LaunchShim] Windows OS is required.");
            return 1;
        }

        string defaultShimDir = GetDefaultShimsDirectory();
        string? selfDir = Path.GetDirectoryName(Environment.ProcessPath);
        string[] excludedDirs = string.IsNullOrWhiteSpace(selfDir)
            ? [defaultShimDir]
            : [defaultShimDir, selfDir];

        if (!TryParseInvocation(args, Environment.ProcessPath, out var invocation, out var parseError))
        {
            LogFailure($"Invocation parse error: {parseError}");
            Console.Error.WriteLine($"[AegisX.LaunchShim] {parseError}");
            return 1;
        }

        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        string? pathextEnv = Environment.GetEnvironmentVariable("PATHEXT");

        string? resolvedTarget = ResolveRealTarget(invocation.Target, pathEnv, pathextEnv, excludedDirs);
        if (string.IsNullOrWhiteSpace(resolvedTarget))
        {
            string msg = $"Unable to locate downstream executable '{invocation.Target}' on PATH outside '{string.Join(";", excludedDirs)}'.";
            LogFailure(msg);
            Console.Error.WriteLine($"[AegisX.LaunchShim] {msg}");
            return 9009;
        }

        var spawnCommand = BuildSpawnCommand(resolvedTarget, invocation.TargetArgs, pathEnv, excludedDirs);
        return ExecuteWithRestrictedToken(spawnCommand.ApplicationName, spawnCommand.CommandLine);
    }

    internal static string GetDefaultShimsDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.GetFullPath(Path.Combine(localAppData, "AegisX", "shims"));
    }

    internal static bool TryParseInvocation(
        string[] args,
        string? processPath,
        out ShimInvocation invocation,
        out string error)
    {
        invocation = default;
        error = string.Empty;

        if (args.Length > 0 && string.Equals(args[0], "--exec", StringComparison.OrdinalIgnoreCase))
        {
            if (args.Length < 2 || string.IsNullOrWhiteSpace(args[1]))
            {
                error = "Usage: AegisX.LaunchShim.exe --exec <target> [args...]";
                return false;
            }

            invocation = new ShimInvocation(args[1].Trim(), args[2..], IsExplicitExec: true);
            return true;
        }

        string? selfExe = string.IsNullOrWhiteSpace(processPath)
            ? Environment.ProcessPath
            : processPath;

        string exeStem = string.IsNullOrWhiteSpace(selfExe)
            ? string.Empty
            : Path.GetFileNameWithoutExtension(selfExe);

        if (string.IsNullOrWhiteSpace(exeStem) ||
            string.Equals(exeStem, "AegisX.LaunchShim", StringComparison.OrdinalIgnoreCase))
        {
            error = "Invoke via a deployed agent shim alias or pass --exec <target> [args...].";
            return false;
        }

        invocation = new ShimInvocation(exeStem, args, IsExplicitExec: false);
        return true;
    }

    internal static string? ResolveRealTarget(
        string target,
        string? pathEnv,
        string? pathextEnv,
        string shimsDirectory) =>
        ResolveRealTarget(target, pathEnv, pathextEnv, [shimsDirectory]);

    internal static string? ResolveRealTarget(
        string target,
        string? pathEnv,
        string? pathextEnv,
        IReadOnlyCollection<string> excludedDirectories)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return null;
        }

        var normalizedExcludedDirs = excludedDirectories
            .Select(SafeNormalizeDirectoryPath)
            .Where(d => !string.IsNullOrEmpty(d))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        string[] extensions = ParsePathExtensions(pathextEnv);
        bool hasExtension = Path.HasExtension(target);

        if (target.Contains(Path.DirectorySeparatorChar) || target.Contains(Path.AltDirectorySeparatorChar))
        {
            return ProbeDirectPath(target, hasExtension, extensions, normalizedExcludedDirs);
        }

        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return null;
        }

        var entries = pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var rawEntry in entries)
        {
            var cleanedEntry = rawEntry.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(cleanedEntry))
            {
                continue;
            }

            string normalizedDir = SafeNormalizeDirectoryPath(cleanedEntry);
            if (string.IsNullOrEmpty(normalizedDir) || normalizedExcludedDirs.Contains(normalizedDir))
            {
                continue;
            }

            if (hasExtension)
            {
                string candidate = Path.Combine(normalizedDir, target);
                if (IsValidExecutableCandidate(candidate, normalizedExcludedDirs))
                {
                    return Path.GetFullPath(candidate);
                }
            }
            else
            {
                foreach (var ext in extensions)
                {
                    string candidate = Path.Combine(normalizedDir, target + ext);
                    if (IsValidExecutableCandidate(candidate, normalizedExcludedDirs))
                    {
                        return Path.GetFullPath(candidate);
                    }
                }
            }
        }

        return null;
    }

    private static readonly Regex NpmCmdNodeLineRegex = new(
        @"(?:^|&)\s*(?:""%_prog%""|""%~?dp0%?[\\/]*node(?:\.exe)?""|node(?:\.exe)?)\s+(?<args>.*?""?%~?dp0%?[\\/]*[^""\r\n]+?\.(?:mjs|cjs|js)""?)\s+%\*\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    internal static SpawnCommand BuildSpawnCommand(
        string resolvedTarget,
        string[] targetArgs,
        string? pathEnv,
        IReadOnlyCollection<string> excludedDirectories)
    {
        string ext = Path.GetExtension(resolvedTarget);
        if (string.Equals(ext, ".cmd", StringComparison.OrdinalIgnoreCase) &&
            TryResolveNodeNpmWrapper(resolvedTarget, targetArgs, pathEnv, excludedDirectories, out var directNodeSpawn))
        {
            return directNodeSpawn;
        }

        if (string.Equals(ext, ".cmd", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(ext, ".bat", StringComparison.OrdinalIgnoreCase))
        {
            string cmdExe = ResolveSystemTool("cmd.exe");
            string innerCommand = BuildQuotedCommandLine(resolvedTarget, targetArgs);
            return new SpawnCommand(
                ApplicationName: cmdExe,
                CommandLine: $"{QuoteArg(cmdExe)} /d /c \"{innerCommand}\"");
        }

        if (string.Equals(ext, ".ps1", StringComparison.OrdinalIgnoreCase))
        {
            string psExe = ResolveRealTarget("pwsh.exe", pathEnv, ".EXE", excludedDirectories)
                ?? ResolveSystemTool(Path.Combine("WindowsPowerShell", "v1.0", "powershell.exe"));
            string tail = BuildQuotedArguments(targetArgs);
            string psArgs = string.IsNullOrEmpty(tail)
                ? $"{QuoteArg(psExe)} -NoProfile -ExecutionPolicy Bypass -File {QuoteArg(resolvedTarget)}"
                : $"{QuoteArg(psExe)} -NoProfile -ExecutionPolicy Bypass -File {QuoteArg(resolvedTarget)} {tail}";
            return new SpawnCommand(ApplicationName: psExe, CommandLine: psArgs);
        }

        return new SpawnCommand(
            ApplicationName: resolvedTarget,
            CommandLine: BuildQuotedCommandLine(resolvedTarget, targetArgs));
    }

    internal static bool TryResolveNodeNpmWrapper(
        string cmdPath,
        string[] targetArgs,
        string? pathEnv,
        IReadOnlyCollection<string> excludedDirectories,
        out SpawnCommand spawnCommand)
    {
        spawnCommand = default;
        try
        {
            var info = new FileInfo(cmdPath);
            if (!info.Exists || info.Length > 16384)
            {
                return false;
            }

            string? cmdDir = Path.GetDirectoryName(Path.GetFullPath(cmdPath));
            if (string.IsNullOrWhiteSpace(cmdDir))
            {
                return false;
            }

            string dp0WithSep = cmdDir.EndsWith(Path.DirectorySeparatorChar)
                ? cmdDir
                : cmdDir + Path.DirectorySeparatorChar;

            string content = File.ReadAllText(cmdPath);
            foreach (var rawLine in content.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 ||
                    line.StartsWith("REM ", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("::", StringComparison.Ordinal))
                {
                    continue;
                }

                var match = NpmCmdNodeLineRegex.Match(line);
                if (!match.Success)
                {
                    continue;
                }

                var rawNodeArgs = match.Groups["args"].Value;
                var parsedTokens = SplitCommandLineTokens(rawNodeArgs);
                if (parsedTokens.Count == 0)
                {
                    continue;
                }

                var expandedTokens = new List<string>(parsedTokens.Count + targetArgs.Length);
                foreach (var token in parsedTokens)
                {
                    expandedTokens.Add(ExpandBatchDp0(token, dp0WithSep));
                }

                string scriptPath = Path.GetFullPath(expandedTokens[^1]);
                if (!File.Exists(scriptPath))
                {
                    continue;
                }

                expandedTokens[^1] = scriptPath;
                expandedTokens.AddRange(targetArgs);

                string? bundledNode = Path.Combine(cmdDir, "node.exe");
                string? nodeExe = File.Exists(bundledNode)
                    ? Path.GetFullPath(bundledNode)
                    : ResolveRealTarget("node.exe", pathEnv, ".EXE", excludedDirectories);

                if (string.IsNullOrWhiteSpace(nodeExe) || !File.Exists(nodeExe))
                {
                    return false;
                }

                spawnCommand = new SpawnCommand(
                    ApplicationName: nodeExe,
                    CommandLine: BuildQuotedCommandLine(nodeExe, expandedTokens.ToArray()));
                return true;
            }
        }
        catch
        {
        }

        return false;
    }

    private static string ExpandBatchDp0(string token, string dp0WithSep)
    {
        string normalized = token;
        foreach (var marker in new[] { "%dp0%\\", "%dp0%/", "%dp0%", "%~dp0\\", "%~dp0/", "%~dp0" })
        {
            normalized = normalized.Replace(marker, dp0WithSep, StringComparison.OrdinalIgnoreCase);
        }

        return normalized;
    }

    private static List<string> SplitCommandLineTokens(string input)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        foreach (char ch in input)
        {
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (char.IsWhiteSpace(ch) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }
                continue;
            }

            current.Append(ch);
        }

        if (current.Length > 0)
        {
            tokens.Add(current.ToString());
        }

        return tokens;
    }

    private static int ExecuteWithRestrictedToken(string? applicationName, string commandLine)
    {
        nint hCurrentToken = nint.Zero;
        nint hRestrictedToken = nint.Zero;
        nint tokenUserBuf = nint.Zero;
        nint tokenGroupsBuf = nint.Zero;
        nint restrictedSidNative = nint.Zero;
        nint sidsToRestrictPtr = nint.Zero;

        try
        {
            if (!OpenProcessToken(
                    GetCurrentProcess(),
                    TokenDuplicate | TokenQuery | TokenAssignPrimary,
                    out hCurrentToken))
            {
                int err = Marshal.GetLastWin32Error();
                LogFailure($"OpenProcessToken failed with Win32 error {err}.");
                Console.Error.WriteLine($"[AegisX.LaunchShim] OpenProcessToken failed (error {err}).");
                return 1;
            }

            if (!TryGetTokenInfoBuffer(hCurrentToken, TokenUserInfoClass, out tokenUserBuf, out int userErr))
            {
                LogFailure($"GetTokenInformation(TokenUser) failed with Win32 error {userErr}.");
                Console.Error.WriteLine($"[AegisX.LaunchShim] GetTokenInformation(TokenUser) failed (error {userErr}).");
                return 1;
            }

            if (!TryGetTokenInfoBuffer(hCurrentToken, TokenGroupsInfoClass, out tokenGroupsBuf, out int groupsErr))
            {
                LogFailure($"GetTokenInformation(TokenGroups) failed with Win32 error {groupsErr}.");
                Console.Error.WriteLine($"[AegisX.LaunchShim] GetTokenInformation(TokenGroups) failed (error {groupsErr}).");
                return 1;
            }

            var restrictedSid = new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null);
            byte[] restrictedSidBytes = new byte[restrictedSid.BinaryLength];
            restrictedSid.GetBinaryForm(restrictedSidBytes, 0);
            restrictedSidNative = Marshal.AllocHGlobal(restrictedSidBytes.Length);
            Marshal.Copy(restrictedSidBytes, 0, restrictedSidNative, restrictedSidBytes.Length);

            var uniqueSidKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var sidPtrs = new List<nint>();

            void AddSidIfUnique(nint sidPtr)
            {
                if (sidPtr == nint.Zero || !IsValidSid(sidPtr))
                {
                    return;
                }

                int len = GetLengthSid(sidPtr);
                if (len <= 0)
                {
                    return;
                }

                byte[] raw = new byte[len];
                Marshal.Copy(sidPtr, raw, 0, len);
                string key = Convert.ToHexString(raw);
                if (uniqueSidKeys.Add(key))
                {
                    sidPtrs.Add(sidPtr);
                }
            }

            // 1. Caller's TokenUser SID
            var tokenUser = Marshal.PtrToStructure<SidAndAttributes>(tokenUserBuf);
            AddSidIfUnique(tokenUser.Sid);

            // 2. Enabled non-deny, non-integrity group SIDs + logon SID
            uint groupCount = unchecked((uint)Marshal.ReadInt32(tokenGroupsBuf));
            int groupsOffset = (int)Marshal.OffsetOf<TokenGroupsHeader>(nameof(TokenGroupsHeader.FirstGroup));
            int entrySize = Marshal.SizeOf<SidAndAttributes>();

            for (uint i = 0; i < groupCount; i++)
            {
                nint entryPtr = nint.Add(tokenGroupsBuf, groupsOffset + (int)i * entrySize);
                var group = Marshal.PtrToStructure<SidAndAttributes>(entryPtr);

                bool isDenyOrIntegrity = (group.Attributes & (SeGroupUseForDenyOnly | SeGroupIntegrity | SeGroupIntegrityEnabled)) != 0;
                if (isDenyOrIntegrity)
                {
                    continue;
                }

                bool isLogonId = (group.Attributes & SeGroupLogonId) == SeGroupLogonId;
                bool isEnabled = (group.Attributes & SeGroupEnabled) != 0;
                if (!isLogonId && !isEnabled)
                {
                    continue;
                }

                AddSidIfUnique(group.Sid);
            }

            // 3. NT AUTHORITY\RESTRICTED (S-1-5-12)
            AddSidIfUnique(restrictedSidNative);

            sidsToRestrictPtr = Marshal.AllocHGlobal(sidPtrs.Count * entrySize);
            for (int i = 0; i < sidPtrs.Count; i++)
            {
                var entry = new SidAndAttributes
                {
                    Sid = sidPtrs[i],
                    Attributes = 0 // Must be 0 for SidsToRestrict in CreateRestrictedToken.
                };
                Marshal.StructureToPtr(entry, nint.Add(sidsToRestrictPtr, i * entrySize), fDeleteOld: false);
            }

            if (!CreateRestrictedToken(
                    hCurrentToken,
                    dwFlags: 0,
                    nDisableSidsCount: 0,
                    pSidsToDisable: nint.Zero,
                    nDeletePrivilegeCount: 0,
                    pPrivilegesToDelete: nint.Zero,
                    nRestrictedSidsCount: (uint)sidPtrs.Count,
                    pSidsToRestrict: sidsToRestrictPtr,
                    out hRestrictedToken))
            {
                int err = Marshal.GetLastWin32Error();
                LogFailure($"CreateRestrictedToken failed with Win32 error {err} (SidCount={sidPtrs.Count}).");
                Console.Error.WriteLine($"[AegisX.LaunchShim] CreateRestrictedToken failed (error {err}).");
                return 1;
            }

            var startupInfo = new StartupInfoW
            {
                cb = Marshal.SizeOf<StartupInfoW>()
            };

            // Mutable null-terminated Unicode buffer for CreateProcessAsUserW.
            char[] cmdLineBuffer = new char[commandLine.Length + 1];
            commandLine.CopyTo(0, cmdLineBuffer, 0, commandLine.Length);
            cmdLineBuffer[^1] = '\0';

            if (!CreateProcessAsUserW(
                    hRestrictedToken,
                    applicationName,
                    cmdLineBuffer,
                    nint.Zero,
                    nint.Zero,
                    bInheritHandles: true,
                    dwCreationFlags: 0,
                    lpEnvironment: nint.Zero,
                    lpCurrentDirectory: Environment.CurrentDirectory,
                    ref startupInfo,
                    out var procInfo))
            {
                int err = Marshal.GetLastWin32Error();
                LogFailure($"CreateProcessAsUserW('{applicationName ?? commandLine}') failed with Win32 error {err}.");
                Console.Error.WriteLine($"[AegisX.LaunchShim] Failed launching '{applicationName ?? commandLine}': {new Win32Exception(err).Message}");
                return 1;
            }

            if (procInfo.hThread != nint.Zero)
            {
                CloseHandle(procInfo.hThread);
            }

            ConsoleCancelEventHandler cancelHandler = (_, e) => e.Cancel = true;
            Console.CancelKeyPress += cancelHandler;
            try
            {
                _ = WaitForSingleObject(procInfo.hProcess, InfiniteWait);
                return GetExitCodeProcess(procInfo.hProcess, out uint exitCode)
                    ? unchecked((int)exitCode)
                    : 0;
            }
            finally
            {
                Console.CancelKeyPress -= cancelHandler;
                if (procInfo.hProcess != nint.Zero)
                {
                    CloseHandle(procInfo.hProcess);
                }
            }
        }
        finally
        {
            if (sidsToRestrictPtr != nint.Zero) Marshal.FreeHGlobal(sidsToRestrictPtr);
            if (restrictedSidNative != nint.Zero) Marshal.FreeHGlobal(restrictedSidNative);
            if (tokenGroupsBuf != nint.Zero) Marshal.FreeHGlobal(tokenGroupsBuf);
            if (tokenUserBuf != nint.Zero) Marshal.FreeHGlobal(tokenUserBuf);
            if (hRestrictedToken != nint.Zero) CloseHandle(hRestrictedToken);
            if (hCurrentToken != nint.Zero) CloseHandle(hCurrentToken);
        }
    }

    private static bool TryGetTokenInfoBuffer(nint hToken, int infoClass, out nint buffer, out int win32Error)
    {
        buffer = nint.Zero;
        win32Error = 0;

        _ = GetTokenInformation(hToken, infoClass, nint.Zero, 0, out int needed);
        int err = Marshal.GetLastWin32Error();
        if (err != ErrorInsufficientBuffer || needed <= 0)
        {
            win32Error = err;
            return false;
        }

        buffer = Marshal.AllocHGlobal(needed);
        if (!GetTokenInformation(hToken, infoClass, buffer, needed, out _))
        {
            win32Error = Marshal.GetLastWin32Error();
            Marshal.FreeHGlobal(buffer);
            buffer = nint.Zero;
            return false;
        }

        return true;
    }

    private static string? ProbeDirectPath(
        string target,
        bool hasExtension,
        string[] extensions,
        HashSet<string> normalizedExcludedDirs)
    {
        if (hasExtension)
        {
            return IsValidExecutableCandidate(target, normalizedExcludedDirs)
                ? Path.GetFullPath(target)
                : null;
        }

        foreach (var ext in extensions)
        {
            string candidate = target + ext;
            if (IsValidExecutableCandidate(candidate, normalizedExcludedDirs))
            {
                return Path.GetFullPath(candidate);
            }
        }

        return null;
    }

    private static bool IsValidExecutableCandidate(string candidatePath, HashSet<string> normalizedExcludedDirs)
    {
        try
        {
            string full = Path.GetFullPath(candidatePath);
            if (!File.Exists(full))
            {
                return false;
            }

            string? dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir))
            {
                string normalizedDir = SafeNormalizeDirectoryPath(dir);
                if (!string.IsNullOrEmpty(normalizedDir) && normalizedExcludedDirs.Contains(normalizedDir))
                {
                    return false;
                }
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string SafeNormalizeDirectoryPath(string dir)
    {
        try
        {
            return NormalizeDirectoryPath(dir);
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string NormalizeDirectoryPath(string dir)
    {
        if (string.IsNullOrWhiteSpace(dir))
        {
            return string.Empty;
        }

        string full = Path.GetFullPath(dir.Trim().Trim('"'));
        return full.Length > 3
            ? full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            : full;
    }

    private static string[] ParsePathExtensions(string? pathextEnv)
    {
        var list = new List<string>();
        if (!string.IsNullOrWhiteSpace(pathextEnv))
        {
            foreach (var raw in pathextEnv.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string ext = raw.StartsWith('.') ? raw : "." + raw;
                if (!list.Contains(ext, StringComparer.OrdinalIgnoreCase))
                {
                    list.Add(ext);
                }
            }
        }

        foreach (var def in DefaultPathExtensions)
        {
            if (!list.Contains(def, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(def);
            }
        }

        return list.ToArray();
    }

    private static string ResolveSystemTool(string relativeUnderSystem32)
    {
        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var candidate = Path.Combine(sys32, relativeUnderSystem32);
        return File.Exists(candidate) ? candidate : Path.GetFileName(relativeUnderSystem32);
    }

    private static string BuildQuotedCommandLine(string executable, string[] args)
    {
        var tail = BuildQuotedArguments(args);
        return string.IsNullOrEmpty(tail)
            ? QuoteArg(executable)
            : $"{QuoteArg(executable)} {tail}";
    }

    private static string BuildQuotedArguments(string[] args)
    {
        if (args.Length == 0)
        {
            return string.Empty;
        }

        return string.Join(" ", args.Select(QuoteArg));
    }

    internal static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg))
        {
            return "\"\"";
        }

        bool needsQuotes = arg.Any(ch => char.IsWhiteSpace(ch) || ch == '"');
        if (!needsQuotes)
        {
            return arg;
        }

        var sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;

        foreach (char ch in arg)
        {
            if (ch == '\\')
            {
                backslashes++;
            }
            else if (ch == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(ch);
            }
        }

        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static void LogFailure(string message)
    {
        try
        {
            var logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AegisX",
                "logs");
            Directory.CreateDirectory(logDir);
            var logPath = Path.Combine(logDir, "launchshim.log");
            var line = $"{DateTimeOffset.UtcNow:O} [pid={Environment.ProcessId}] {message}{Environment.NewLine}";
            File.AppendAllText(logPath, line);
        }
        catch
        {
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public nint Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenGroupsHeader
    {
        public uint GroupCount;
        public SidAndAttributes FirstGroup;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoW
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public nint lpReserved2;
        public nint hStdInput;
        public nint hStdOutput;
        public nint hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint hProcess;
        public nint hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(nint hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(nint hProcess, out uint lpExitCode);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint ProcessHandle, uint DesiredAccess, out nint TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        nint TokenHandle,
        int TokenInformationClass,
        nint TokenInformation,
        int TokenInformationLength,
        out int ReturnLength);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsValidSid(nint pSid);

    [DllImport("advapi32.dll")]
    private static extern int GetLengthSid(nint pSid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateRestrictedToken(
        nint ExistingTokenHandle,
        uint dwFlags,
        uint nDisableSidsCount,
        nint pSidsToDisable,
        uint nDeletePrivilegeCount,
        nint pPrivilegesToDelete,
        uint nRestrictedSidsCount,
        nint pSidsToRestrict,
        out nint NewTokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUserW(
        nint hToken,
        string? lpApplicationName,
        [In, Out] char[] lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);
}
