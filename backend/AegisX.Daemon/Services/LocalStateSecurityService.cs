using System.Security.AccessControl;
using System.Security.Principal;
using AegisX.Daemon.Native;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisX.Daemon.Services;

/// <summary>
/// Hardens sensitive AegisX local data files (<c>aegisx.db*</c>, <c>db.key.dpapi</c>,
/// and <c>.aegisx</c> / <c>.dpapi</c> vault artifacts) with file-scoped <c>S-1-5-12</c>
/// <c>Deny Read | Write | Delete</c> ACLs while explicitly preserving read/execute access
/// on <c>daemon.clean-exit</c>, <c>bin/</c>, <c>shims/</c>, and <c>logs/</c>.
/// </summary>
public sealed class LocalStateSecurityService
{
    private static readonly SecurityIdentifier RestrictedSid = new(WellKnownSidType.RestrictedCodeSid, null);
    private const FileSystemRights SensitiveFileDenyRights =
        FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Delete;

    private readonly ILogger<LocalStateSecurityService> _logger;

    public LocalStateSecurityService(ILogger<LocalStateSecurityService>? logger = null)
    {
        _logger = logger ?? NullLogger<LocalStateSecurityService>.Instance;
    }

    public Task ProtectSensitiveFilesAsync(
        string? databaseFilePath,
        string? dbKeyFilePath,
        string? vaultDirectory,
        CancellationToken ct = default)
    {
        return Task.Run(() => ProtectSensitiveFiles(databaseFilePath, dbKeyFilePath, vaultDirectory, ct), ct);
    }

    public void ProtectSensitiveFiles(
        string? databaseFilePath,
        string? dbKeyFilePath,
        string? vaultDirectory,
        CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            if (new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId))
            {
                return;
            }
        }
        catch
        {
            return;
        }

        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(databaseFilePath))
        {
            string fullDb = Path.GetFullPath(Environment.ExpandEnvironmentVariables(databaseFilePath.Trim()));
            AddIfExists(targets, fullDb);
            AddIfExists(targets, $"{fullDb}-wal");
            AddIfExists(targets, $"{fullDb}-shm");
        }

        if (!string.IsNullOrWhiteSpace(dbKeyFilePath))
        {
            string fullKey = Path.GetFullPath(Environment.ExpandEnvironmentVariables(dbKeyFilePath.Trim()));
            AddIfExists(targets, fullKey);
        }

        if (!string.IsNullOrWhiteSpace(vaultDirectory))
        {
            string fullVault = Path.GetFullPath(Environment.ExpandEnvironmentVariables(vaultDirectory.Trim()));
            if (Directory.Exists(fullVault))
            {
                try
                {
                    foreach (var file in Directory.EnumerateFiles(fullVault, "*", SearchOption.AllDirectories))
                    {
                        if (ct.IsCancellationRequested)
                        {
                            break;
                        }

                        if (file.EndsWith(".aegisx", StringComparison.OrdinalIgnoreCase) ||
                            file.EndsWith(".dpapi", StringComparison.OrdinalIgnoreCase))
                        {
                            targets.Add(file);
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _logger.LogDebug(ex, "Unable to enumerate vault directory '{VaultDir}' for sensitive file ACL hardening.", fullVault);
                }
            }
        }

        foreach (var filePath in targets)
        {
            if (ct.IsCancellationRequested)
            {
                break;
            }

            if (IsExcludedStateArtifact(filePath))
            {
                continue;
            }

            ApplyDenyReadWriteDeleteIfNeeded(filePath);
        }
    }

    public bool HasSensitiveDenyRule(string filePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return false;
        }

        try
        {
            var security = new FileInfo(filePath).GetAccessControl(AccessControlSections.Access);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
            {
                if (rule.IdentityReference is SecurityIdentifier sid &&
                    sid.Equals(RestrictedSid) &&
                    rule.AccessControlType == AccessControlType.Deny &&
                    (rule.FileSystemRights & SensitiveFileDenyRights) == SensitiveFileDenyRights)
                {
                    return true;
                }
            }
        }
        catch
        {
        }

        return false;
    }

    private void ApplyDenyReadWriteDeleteIfNeeded(string filePath)
    {
        try
        {
            if (!File.Exists(filePath) || !IsNtfsPath(filePath))
            {
                return;
            }

            var info = new FileInfo(filePath);
            var security = info.GetAccessControl(AccessControlSections.Access);

            bool alreadyProtected = false;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
            {
                if (rule.IdentityReference is SecurityIdentifier sid &&
                    sid.Equals(RestrictedSid) &&
                    rule.AccessControlType == AccessControlType.Deny &&
                    (rule.FileSystemRights & SensitiveFileDenyRights) == SensitiveFileDenyRights)
                {
                    alreadyProtected = true;
                    break;
                }
            }

            if (alreadyProtected)
            {
                return;
            }

            var denyRule = new FileSystemAccessRule(
                RestrictedSid,
                SensitiveFileDenyRights,
                AccessControlType.Deny);
            security.AddAccessRule(denyRule);
            info.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or IOException or PlatformNotSupportedException)
        {
            _logger.LogWarning(ex, "Unable to apply file-scoped S-1-5-12 protection on '{FilePath}'.", filePath);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unexpected failure applying file-scoped S-1-5-12 protection on '{FilePath}'.", filePath);
        }
    }

    private static bool IsExcludedStateArtifact(string filePath)
    {
        var name = Path.GetFileName(filePath);
        if (string.Equals(name, "daemon.clean-exit", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var normalized = filePath.Replace('/', '\\');
        return normalized.Contains(@"\shims\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\bin\", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains(@"\logs\", StringComparison.OrdinalIgnoreCase);
    }

    private static void AddIfExists(HashSet<string> targets, string path)
    {
        if (File.Exists(path))
        {
            targets.Add(path);
        }
    }

    private static bool IsNtfsPath(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            if (string.IsNullOrWhiteSpace(root))
            {
                return false;
            }

            return string.Equals(new DriveInfo(root).DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}
