using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace AegisX.Daemon.Contracts;

/// <summary>
/// Normalizes, validates, and optionally user-SID-scopes Windows Named Pipe endpoints (e.g. <c>\\.\pipe\aegisx-mcp</c>)
/// and instance mutex names for multi-user portability and cross-session isolation.
/// </summary>
public static class PipeEndpointHelper
{
    public const string PipePrefix = @"\\.\pipe\";
    public const string DefaultPipeName = "aegisx-mcp";
    public const string DefaultEndpoint = PipePrefix + DefaultPipeName;

    public static string ExtractPipeName(string endpoint)
    {
        if (!TryExtractPipeName(endpoint, out var pipeName, out var error))
        {
            throw new ArgumentException(error ?? "Invalid named pipe endpoint.", nameof(endpoint));
        }

        return pipeName;
    }

    public static bool TryExtractPipeName(
        string? endpoint,
        out string pipeName,
        [NotNullWhen(false)] out string? error)
    {
        pipeName = string.Empty;

        if (string.IsNullOrWhiteSpace(endpoint))
        {
            error = "Named pipe endpoint must not be empty.";
            return false;
        }

        var trimmed = endpoint.Trim();
        var candidate = trimmed.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase)
            ? trimmed[PipePrefix.Length..]
            : trimmed;

        if (string.IsNullOrWhiteSpace(candidate))
        {
            error = "Named pipe name after '\\\\.\\pipe\\' must not be empty.";
            return false;
        }

        if (candidate.Contains('\\') || candidate.Contains('/'))
        {
            error = $"Named pipe name '{candidate}' must not contain path separators ('\\' or '/').";
            return false;
        }

        if (candidate.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            error = $"Named pipe name '{candidate}' contains invalid characters.";
            return false;
        }

        pipeName = candidate;
        error = null;
        return true;
    }

    public static string NormalizeEndpoint(string? endpoint)
    {
        var pipeName = ExtractPipeName(string.IsNullOrWhiteSpace(endpoint) ? DefaultEndpoint : endpoint);
        return PipePrefix + pipeName;
    }

    public static string GetCurrentUserSidToken(string? sidOverride = null)
    {
        var rawSid = !string.IsNullOrWhiteSpace(sidOverride)
            ? sidOverride.Trim()
            : TryGetWindowsUserSid();

        if (string.IsNullOrWhiteSpace(rawSid))
        {
            rawSid = $"{Environment.UserDomainName}\\{Environment.UserName}";
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(rawSid));
        return Convert.ToHexString(hash.AsSpan(0, 6)).ToLowerInvariant();
    }

    public static string BuildUserSidScopedPipeName(string? endpointOrPipeName = null, string? sidOverride = null)
    {
        var baseName = ExtractPipeName(string.IsNullOrWhiteSpace(endpointOrPipeName)
            ? DefaultEndpoint
            : endpointOrPipeName);

        var token = GetCurrentUserSidToken(sidOverride);
        var suffix = $"-{token}";
        return baseName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? baseName
            : $"{baseName}{suffix}";
    }

    public static string BuildUserSidScopedEndpoint(string? endpoint = null, string? sidOverride = null) =>
        PipePrefix + BuildUserSidScopedPipeName(endpoint, sidOverride);

    public static string ResolveEndpoint(string? endpoint, bool scopeByUserSid, string? sidOverride = null) =>
        scopeByUserSid
            ? BuildUserSidScopedEndpoint(endpoint, sidOverride)
            : NormalizeEndpoint(endpoint);

    public static string BuildUserSidScopedMutexName(string baseName = "AegisX.Daemon", string? sidOverride = null)
    {
        var cleanBase = string.IsNullOrWhiteSpace(baseName) ? "AegisX.Daemon" : baseName.Trim();
        var token = GetCurrentUserSidToken(sidOverride);
        return $@"Local\{cleanBase}.{token}";
    }

    private static string? TryGetWindowsUserSid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
        catch
        {
            return null;
        }
    }
}
