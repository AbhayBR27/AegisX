using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace AegisX.Daemon.Native;

public enum PeSubsystemKind
{
    Unknown = 0,
    WindowsGui = 2,
    WindowsCui = 3
}

/// <summary>
/// Fast, cached PE Optional Header <c>Subsystem</c> inspector distinguishing Windows GUI desktop apps
/// (<c>IMAGE_SUBSYSTEM_WINDOWS_GUI = 2</c>) from console CLI binaries (<c>IMAGE_SUBSYSTEM_WINDOWS_CUI = 3</c>),
/// with Squirrel/Electron/WindowsApps path fallback when files are absent or inaccessible.
/// </summary>
public sealed class PeSubsystemReader
{
    private const ushort DosSignatureMz = 0x5A4D;
    private const uint PeSignature = 0x00004550; // "PE\0\0"
    private const ushort Pe32Magic = 0x010B;
    private const ushort Pe32PlusMagic = 0x020B;
    private const ushort SubsystemWindowsGui = 2;
    private const ushort SubsystemWindowsCui = 3;
    private const int OptionalHeaderSubsystemOffset = 0x44;

    private static readonly Regex DesktopVersionedAppFolderRegex = new(
        @"[\\/]app-\d+\.\d+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly ConcurrentDictionary<string, PeSubsystemKind> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<string?, PeSubsystemKind>? _overrideInspector;

    public PeSubsystemReader(Func<string?, PeSubsystemKind>? overrideInspector = null)
    {
        _overrideInspector = overrideInspector;
    }

    public PeSubsystemKind Inspect(string? executablePathOrCommandLine)
    {
        if (string.IsNullOrWhiteSpace(executablePathOrCommandLine))
        {
            return PeSubsystemKind.Unknown;
        }

        if (_overrideInspector is not null)
        {
            return _overrideInspector(executablePathOrCommandLine);
        }

        var normalized = NormalizeExecutablePath(executablePathOrCommandLine);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return PeSubsystemKind.Unknown;
        }

        return _cache.GetOrAdd(normalized, static path => InspectUncached(path));
    }

    internal static PeSubsystemKind InspectUncached(string normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath))
        {
            return PeSubsystemKind.Unknown;
        }

        var ext = Path.GetExtension(normalizedPath);
        if (ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            return PeSubsystemKind.WindowsCui;
        }

        try
        {
            if (File.Exists(normalizedPath))
            {
                using var fs = new FileStream(normalizedPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length >= 0x40)
                {
                    using var br = new BinaryReader(fs);
                    ushort mz = br.ReadUInt16();
                    if (mz == DosSignatureMz)
                    {
                        fs.Seek(0x3C, SeekOrigin.Begin);
                        uint eLfanew = br.ReadUInt32();
                        if (eLfanew >= 0x40 && eLfanew <= fs.Length - (24 + OptionalHeaderSubsystemOffset + 2))
                        {
                            fs.Seek(eLfanew, SeekOrigin.Begin);
                            uint peSig = br.ReadUInt32();
                            if (peSig == PeSignature)
                            {
                                // Skip 20-byte COFF FileHeader to reach OptionalHeader.
                                long optionalHeaderOffset = eLfanew + 24;
                                fs.Seek(optionalHeaderOffset, SeekOrigin.Begin);
                                ushort magic = br.ReadUInt16();
                                if (magic is Pe32Magic or Pe32PlusMagic)
                                {
                                    fs.Seek(optionalHeaderOffset + OptionalHeaderSubsystemOffset, SeekOrigin.Begin);
                                    ushort subsystem = br.ReadUInt16();
                                    return subsystem switch
                                    {
                                        SubsystemWindowsGui => PeSubsystemKind.WindowsGui,
                                        SubsystemWindowsCui => PeSubsystemKind.WindowsCui,
                                        _ => PeSubsystemKind.Unknown
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }
        catch
        {
        }

        // Heuristic fallback when executable is missing on disk or locked: Squirrel/Electron/Store desktop app paths.
        if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) &&
            IsKnownGuiDesktopInstallPath(normalizedPath))
        {
            return PeSubsystemKind.WindowsGui;
        }

        return PeSubsystemKind.Unknown;
    }

    internal static bool IsKnownGuiDesktopInstallPath(string path) =>
        DesktopVersionedAppFolderRegex.IsMatch(path) ||
        path.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("/WindowsApps/", StringComparison.OrdinalIgnoreCase);

    internal static string NormalizeExecutablePath(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith('"'))
        {
            int closing = trimmed.IndexOf('"', 1);
            if (closing > 1)
            {
                trimmed = trimmed[1..closing];
            }
        }
        else if (!File.Exists(trimmed))
        {
            int exeIdx = trimmed.IndexOf(".exe ", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0)
            {
                trimmed = trimmed[..(exeIdx + 4)];
            }
        }

        trimmed = trimmed.Trim().Trim('"');
        if (trimmed.StartsWith(@"\??\", StringComparison.Ordinal) ||
            trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }

        try
        {
            return Path.IsPathRooted(trimmed)
                ? Path.GetFullPath(trimmed)
                : trimmed;
        }
        catch
        {
            return trimmed;
        }
    }
}
