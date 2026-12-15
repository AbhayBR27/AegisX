using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace AegisX.Services;

/// <summary>
/// Manages the current-user DPAPI-sealed clean-exit marker written by a graceful
/// <c>AegisX.Daemon</c> shutdown so <c>AegisX.LaunchShim</c>, <c>AegisX.HookBridge</c>,
/// and <c>AegisX.McpProxy</c> can allow uninterrupted pass-through when AegisX exits cleanly,
/// while remaining strictly fail-closed on unexpected daemon crashes/kills or while the pipe is live.
/// </summary>
public static class DaemonCleanExitState
{
    public const string MarkerFileName = "daemon.clean-exit";
    private const string PipePrefix = @"\\.\pipe\";
    private const string DefaultPipeName = "aegisx-mcp";
    private const uint CryptProtectUiForbidden = 0x1;
    private const uint NmpWaitNoWait = 0x00000001;
    private const int ErrorFileNotFound = 2;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] DpapiEntropy = Utf8NoBom.GetBytes("AegisX.CleanExit.v1");
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true
    };

    private sealed record CleanExitPayload(
        int Version,
        string UserSid,
        DateTimeOffset ExitedUtc);

    public static string ResolveStateDirectory(string? stateDirectoryOverride = null)
    {
        if (!string.IsNullOrWhiteSpace(stateDirectoryOverride))
        {
            return Path.GetFullPath(Environment.ExpandEnvironmentVariables(stateDirectoryOverride).Trim());
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Environment.ExpandEnvironmentVariables("%LOCALAPPDATA%");
        }

        return Path.GetFullPath(Path.Combine(localAppData, "AegisX"));
    }

    public static string GetMarkerFilePath(string? stateDirectoryOverride = null) =>
        Path.Combine(ResolveStateDirectory(stateDirectoryOverride), MarkerFileName);

    public static string ResolveDefaultScopedPipeEndpoint()
    {
        string rawSid = GetCurrentUserIdentityToken();
        byte[] hash = SHA256.HashData(Utf8NoBom.GetBytes(rawSid));
        string token = Convert.ToHexString(hash.AsSpan(0, 6)).ToLowerInvariant();
        return $"{PipePrefix}{DefaultPipeName}-{token}";
    }

    public static string NormalizePipeEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return ResolveDefaultScopedPipeEndpoint();
        }

        var trimmed = endpoint.Trim();
        return trimmed.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase)
            ? PipePrefix + trimmed[PipePrefix.Length..].TrimStart('\\', '/')
            : PipePrefix + trimmed.TrimStart('\\', '/');
    }

    public static bool IsDaemonPipeListening(string? resolvedPipeEndpoint = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        string normalized = NormalizePipeEndpoint(resolvedPipeEndpoint);
        try
        {
            if (WaitNamedPipeW(normalized, NmpWaitNoWait))
            {
                return true;
            }

            int lastError = Marshal.GetLastWin32Error();
            return lastError != ErrorFileNotFound;
        }
        catch
        {
            return true;
        }
    }

    public static void WriteCleanExitMarker(string? stateDirectoryOverride = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string stateDir = ResolveStateDirectory(stateDirectoryOverride);
        Directory.CreateDirectory(stateDir);
        string markerPath = Path.Combine(stateDir, MarkerFileName);

        var payload = new CleanExitPayload(
            Version: 1,
            UserSid: GetCurrentUserIdentityToken(),
            ExitedUtc: DateTimeOffset.UtcNow);

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        byte[] sealedBytes = DpapiProtect(plaintext, DpapiEntropy);

        string tempPath = $"{markerPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(tempPath, sealedBytes);
            File.Move(tempPath, markerPath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
            }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static void DeleteCleanExitMarker(string? stateDirectoryOverride = null)
    {
        try
        {
            string markerPath = GetMarkerFilePath(stateDirectoryOverride);
            if (!File.Exists(markerPath))
            {
                return;
            }

            try
            {
                File.SetAttributes(markerPath, FileAttributes.Normal);
            }
            catch
            {
            }

            File.Delete(markerPath);
        }
        catch
        {
        }
    }

    public static bool HasValidCleanExitMarker(string? stateDirectoryOverride = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            string markerPath = GetMarkerFilePath(stateDirectoryOverride);
            if (!File.Exists(markerPath))
            {
                return false;
            }

            byte[] sealedBytes = File.ReadAllBytes(markerPath);
            if (sealedBytes.Length == 0 || sealedBytes.Length > 64 * 1024)
            {
                return false;
            }

            byte[] plaintext = DpapiUnprotect(sealedBytes, DpapiEntropy);
            try
            {
                var payload = JsonSerializer.Deserialize<CleanExitPayload>(plaintext, JsonOptions);
                if (payload is null ||
                    payload.Version != 1 ||
                    string.IsNullOrWhiteSpace(payload.UserSid))
                {
                    return false;
                }

                string expectedSid = GetCurrentUserIdentityToken();
                if (!string.Equals(payload.UserSid.Trim(), expectedSid, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                return payload.ExitedUtc <= DateTimeOffset.UtcNow.AddMinutes(5);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch
        {
            return false;
        }
    }

    public static bool IsCleanExitPassThroughActive(
        string? resolvedPipeEndpoint = null,
        string? stateDirectoryOverride = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        if (IsDaemonPipeListening(resolvedPipeEndpoint))
        {
            return false;
        }

        return HasValidCleanExitMarker(stateDirectoryOverride);
    }

    private static string GetCurrentUserIdentityToken()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var sid = identity.User?.Value;
                if (!string.IsNullOrWhiteSpace(sid))
                {
                    return sid.Trim();
                }
            }
            catch
            {
            }
        }

        return $"{Environment.UserDomainName}\\{Environment.UserName}";
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public nint pbData;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WaitNamedPipeW(string lpNamedPipeName, uint nTimeOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        nint ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint LocalFree(nint hMem);

    private static byte[] DpapiProtect(byte[] data, byte[] entropy)
    {
        var inBlob = AllocBlob(data);
        var entropyBlob = AllocBlob(entropy);
        DATA_BLOB outBlob = default;

        try
        {
            if (!CryptProtectData(ref inBlob, null, ref entropyBlob, nint.Zero, nint.Zero, CryptProtectUiForbidden, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptProtectData failed for clean-exit marker.");
            }

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, output.Length);
            return output;
        }
        finally
        {
            FreeBlob(inBlob);
            FreeBlob(entropyBlob);
            if (outBlob.pbData != nint.Zero)
            {
                LocalFree(outBlob.pbData);
            }
        }
    }

    private static byte[] DpapiUnprotect(byte[] encryptedData, byte[] entropy)
    {
        var inBlob = AllocBlob(encryptedData);
        var entropyBlob = AllocBlob(entropy);
        DATA_BLOB outBlob = default;

        try
        {
            if (!CryptUnprotectData(ref inBlob, nint.Zero, ref entropyBlob, nint.Zero, nint.Zero, CryptProtectUiForbidden, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptUnprotectData failed for clean-exit marker.");
            }

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, output.Length);
            return output;
        }
        finally
        {
            FreeBlob(inBlob);
            FreeBlob(entropyBlob);
            if (outBlob.pbData != nint.Zero)
            {
                LocalFree(outBlob.pbData);
            }
        }
    }

    private static DATA_BLOB AllocBlob(byte[] data)
    {
        if (data.Length == 0)
        {
            return new DATA_BLOB { cbData = 0, pbData = nint.Zero };
        }

        nint ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data, 0, ptr, data.Length);
        return new DATA_BLOB { cbData = data.Length, pbData = ptr };
    }

    private static void FreeBlob(DATA_BLOB blob)
    {
        if (blob.pbData != nint.Zero)
        {
            Marshal.FreeHGlobal(blob.pbData);
        }
    }
}
