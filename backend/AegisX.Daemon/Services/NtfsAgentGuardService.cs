using System.Security.AccessControl;
using System.Security.Principal;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Workers;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Logging;

namespace AegisX.Daemon.Services;

/// <summary>
/// Generalized, non-admin OS-level NTFS guard applying reversible <c>Deny</c> ACEs targeting
/// <c>NT AUTHORITY\RESTRICTED</c> (<c>S-1-5-12</c>) on any registered NTFS workspace so shimmed
/// AI agents are kernel-blocked without ever restricting normal human terminals or Explorer.
/// </summary>
public sealed class NtfsAgentGuardService : IWorkspaceOsGuard
{
    private static readonly SecurityIdentifier RestrictedSid = new(WellKnownSidType.RestrictedCodeSid, null);
    private readonly SemaphoreSlim _aclLock = new(1, 1);
    private readonly ILogger<NtfsAgentGuardService> _logger;

    public NtfsAgentGuardService(ILogger<NtfsAgentGuardService> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task SyncWorkspaceAsync(ProjectWorkspace workspace, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(workspace.Path))
        {
            return;
        }

        await _aclLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ApplyWorkspaceAclLocked(workspace);
        }
        finally
        {
            _aclLock.Release();
        }
    }

    public async Task ClearWorkspaceAsync(string canonicalPath, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(canonicalPath))
        {
            return;
        }

        await _aclLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ClearPathAclLocked(canonicalPath);
        }
        finally
        {
            _aclLock.Release();
        }
    }

    public async Task SyncAllWorkspacesAsync(IReadOnlyCollection<ProjectWorkspace> workspaces, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(workspaces);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        await _aclLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            foreach (var workspace in workspaces)
            {
                ct.ThrowIfCancellationRequested();
                ApplyWorkspaceAclLocked(workspace);
            }
        }
        finally
        {
            _aclLock.Release();
        }
    }

    private void ApplyWorkspaceAclLocked(ProjectWorkspace workspace)
    {
        string workspacePath;
        try
        {
            workspacePath = Path.GetFullPath(workspace.Path.Trim());
        }
        catch
        {
            return;
        }

        if (!Directory.Exists(workspacePath) || !IsNtfsDirectory(workspacePath))
        {
            return;
        }

        try
        {
            var basicRules = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules);
            bool blockListDir = workspace.IsGuardAttached &&
                basicRules.Any(r =>
                    string.Equals(ToolActionMapper.NormalizeTool(r.Tool), ToolActionMapper.ListDirectory, StringComparison.Ordinal) &&
                    r.Decision == PolicyRuleDecision.Block);

            bool blockReadFile = workspace.IsGuardAttached &&
                basicRules.Any(r =>
                    string.Equals(ToolActionMapper.NormalizeTool(r.Tool), ToolActionMapper.ReadFile, StringComparison.Ordinal) &&
                    r.Decision == PolicyRuleDecision.Block);

            var dirInfo = new DirectoryInfo(workspacePath);
            var security = dirInfo.GetAccessControl(AccessControlSections.Access);

            bool hadExplicitRestrictedRules = HasExplicitSidRule(security, RestrictedSid);
            security.PurgeAccessRules(RestrictedSid);

            if (blockListDir)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    RestrictedSid,
                    FileSystemRights.ListDirectory,
                    InheritanceFlags.ContainerInherit,
                    PropagationFlags.None,
                    AccessControlType.Deny));
            }

            if (blockReadFile)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    RestrictedSid,
                    FileSystemRights.ReadData,
                    InheritanceFlags.ObjectInherit,
                    PropagationFlags.InheritOnly,
                    AccessControlType.Deny));
            }

            if (hadExplicitRestrictedRules || blockListDir || blockReadFile)
            {
                ProjectFolderGuardWorker.SuppressInternalWritePath(workspacePath);
                dirInfo.SetAccessControl(security);
            }

            SyncMetadataFoldersLocked(workspacePath, allowMetadataRead: blockListDir || blockReadFile);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to apply NTFS S-1-5-12 guardrails on workspace '{WorkspacePath}'.", workspacePath);
        }
    }

    private void ClearPathAclLocked(string canonicalPath)
    {
        string workspacePath;
        try
        {
            workspacePath = Path.GetFullPath(canonicalPath.Trim());
        }
        catch
        {
            return;
        }

        if (!Directory.Exists(workspacePath) || !IsNtfsDirectory(workspacePath))
        {
            return;
        }

        try
        {
            var dirInfo = new DirectoryInfo(workspacePath);
            var security = dirInfo.GetAccessControl(AccessControlSections.Access);
            if (HasExplicitSidRule(security, RestrictedSid))
            {
                security.PurgeAccessRules(RestrictedSid);
                ProjectFolderGuardWorker.SuppressInternalWritePath(workspacePath);
                dirInfo.SetAccessControl(security);
            }

            SyncMetadataFoldersLocked(workspacePath, allowMetadataRead: false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to strip NTFS S-1-5-12 guardrails from '{WorkspacePath}'.", workspacePath);
        }
    }

    private static void SyncMetadataFoldersLocked(string workspacePath, bool allowMetadataRead)
    {
        foreach (var folderName in new[] { WorkspaceClassFolderSyncService.ClassFolderName, ".class" })
        {
            var metaDir = Path.Combine(workspacePath, folderName);
            if (!Directory.Exists(metaDir))
            {
                continue;
            }

            try
            {
                var metaInfo = new DirectoryInfo(metaDir);
                var metaSecurity = metaInfo.GetAccessControl(AccessControlSections.Access);
                bool hadRule = HasExplicitSidRule(metaSecurity, RestrictedSid);

                if (allowMetadataRead)
                {
                    if (!metaSecurity.AreAccessRulesProtected)
                    {
                        metaSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
                        ProjectFolderGuardWorker.SuppressInternalWritePath(metaDir);
                        metaInfo.SetAccessControl(metaSecurity);
                        metaSecurity = metaInfo.GetAccessControl(AccessControlSections.Access);
                    }

                    metaSecurity.PurgeAccessRules(RestrictedSid);
                    metaSecurity.AddAccessRule(new FileSystemAccessRule(
                        RestrictedSid,
                        FileSystemRights.ReadData |
                        FileSystemRights.ListDirectory |
                        FileSystemRights.ReadAttributes |
                        FileSystemRights.ReadExtendedAttributes,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    ProjectFolderGuardWorker.SuppressInternalWritePath(metaDir);
                    metaInfo.SetAccessControl(metaSecurity);
                }
                else if (hadRule || metaSecurity.AreAccessRulesProtected)
                {
                    metaSecurity.PurgeAccessRules(RestrictedSid);
                    metaSecurity.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                    ProjectFolderGuardWorker.SuppressInternalWritePath(metaDir);
                    metaInfo.SetAccessControl(metaSecurity);
                }
            }
            catch
            {
            }
        }
    }

    private static bool HasExplicitSidRule(DirectorySecurity security, SecurityIdentifier sid)
    {
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsNtfsDirectory(string fullPath)
    {
        try
        {
            var root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrWhiteSpace(root))
            {
                return false;
            }

            var drive = new DriveInfo(root);
            return string.Equals(drive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}
