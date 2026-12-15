using System.Security.AccessControl;
using System.Security.Principal;
using AegisX.Daemon.Contracts;
using AegisX.Daemon.Native;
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
    private static readonly HashSet<string> SkippedScanDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules",
        ".venv",
        "venv",
        "bin",
        "obj",
        ".git",
        "__pycache__",
        WorkspaceClassFolderSyncService.ClassFolderName,
        ".class"
    };

    private static readonly string[] GitCommitTargetSubdirectories =
    [
        "refs",
        "logs",
        "objects"
    ];

    private readonly SemaphoreSlim _aclLock = new(1, 1);
    private readonly ILogger<NtfsAgentGuardService> _logger;
    private readonly IAgentDiscoveryService? _discoveryService;
    private readonly Dictionary<string, HashSet<string>> _appliedGapDirsByWorkspace = new(StringComparer.OrdinalIgnoreCase);

    public NtfsAgentGuardService(
        ILogger<NtfsAgentGuardService> logger,
        IAgentDiscoveryService? discoveryService = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _discoveryService = discoveryService;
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
            await Task.Run(() => ApplyWorkspaceAclLocked(workspace, allWorkspaces: null), ct).ConfigureAwait(false);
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
            await Task.Run(() => ClearPathAclLocked(canonicalPath, skippedDescendantPaths: null), ct).ConfigureAwait(false);
        }
        finally
        {
            _aclLock.Release();
        }
    }

    public Task SyncAllWorkspacesAsync(IReadOnlyCollection<ProjectWorkspace> workspaces, CancellationToken ct = default) =>
        SyncWorkspaceTreeAsync(workspaces, targetWorkspaceIds: null, ct);

    public async Task SyncWorkspaceTreeAsync(
        IReadOnlyCollection<ProjectWorkspace> allWorkspaces,
        IReadOnlyCollection<string>? targetWorkspaceIds = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(allWorkspaces);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        await _aclLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await Task.Run(() =>
            {
                var snapshotList = allWorkspaces.Where(w => w is not null).ToList();
                WorkspacePathHierarchy.ApplyHierarchyMetadata(snapshotList);

                var targetSet = targetWorkspaceIds is { Count: > 0 }
                    ? new HashSet<string>(targetWorkspaceIds, StringComparer.OrdinalIgnoreCase)
                    : null;

                // Always sync top-down (shortest canonical path first) so parents apply/clear before children.
                var ordered = snapshotList
                    .OrderBy(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path).Length)
                    .ThenBy(w => w.Path, StringComparer.OrdinalIgnoreCase);

                foreach (var workspace in ordered)
                {
                    ct.ThrowIfCancellationRequested();
                    if (targetSet is not null && !targetSet.Contains(workspace.Id))
                    {
                        continue;
                    }

                    ApplyWorkspaceAclLocked(workspace, snapshotList);
                }
            }, ct).ConfigureAwait(false);
        }
        finally
        {
            _aclLock.Release();
        }
    }

    public async Task ClearAllWorkspacesAsync(IReadOnlyCollection<ProjectWorkspace> workspaces, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(workspaces);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        await _aclLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await Task.Run(() =>
            {
                var snapshotList = workspaces.Where(w => w is not null).ToList();
                ClearAllGapTraversalAclsLocked(snapshotList);

                // Clear bottom-up (children before parents) so explicit child Allow/Deny ACEs are stripped first.
                var ordered = snapshotList
                    .OrderByDescending(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path).Length)
                    .ThenBy(w => w.Path, StringComparer.OrdinalIgnoreCase);

                var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var workspace in ordered)
                {
                    ct.ThrowIfCancellationRequested();
                    var normPath = WorkspacePathHierarchy.NormalizeComparablePath(workspace.Path);
                    if (string.IsNullOrWhiteSpace(normPath) || !seenPaths.Add(normPath))
                    {
                        continue;
                    }

                    var skipped = GetSkippedDescendantPaths(normPath, snapshotList);
                    ClearPathAclLocked(workspace.Path, skipped);
                }
            }, ct).ConfigureAwait(false);
        }
        finally
        {
            _aclLock.Release();
        }
    }

    /// <summary>
    /// Denies write/modify/delete permissions targeting <c>NT AUTHORITY\RESTRICTED</c> (<c>S-1-5-12</c>)
    /// on the AegisX local state directory so restricted child agents cannot forge or delete
    /// <c>daemon.clean-exit</c>, while leaving the normal Windows user 100% unrestricted.
    /// </summary>
    public void ProtectStateDirectory(string stateDirectory)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(stateDirectory))
        {
            return;
        }

        try
        {
            string fullPath = Path.GetFullPath(stateDirectory.Trim());
            Directory.CreateDirectory(fullPath);
            if (!IsNtfsDirectory(fullPath))
            {
                return;
            }

            var desired = new FileSystemAccessRule(
                RestrictedSid,
                FileSystemRights.WriteData |
                FileSystemRights.AppendData |
                FileSystemRights.CreateFiles |
                FileSystemRights.CreateDirectories |
                FileSystemRights.WriteAttributes |
                FileSystemRights.WriteExtendedAttributes |
                FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Deny);

            var info = new DirectoryInfo(fullPath);
            var security = info.GetAccessControl(AccessControlSections.Access);

            // Never apply Deny Write for S-1-5-12 to our own state directory if the daemon process
            // itself is already running inside a restricted-token sandbox; otherwise it would lock itself
            // out of SQLite, logs, vault, and daemon.clean-exit.
            if (new ProcessTokenNative().IsProcessTokenRestricted(Environment.ProcessId))
            {
                if (HasExplicitSidRule(security, RestrictedSid))
                {
                    RemoveAllExplicitRestrictedRules(security);
                    info.SetAccessControl(security);
                }

                return;
            }

            if (HasExactRestrictedRules(security, [desired]))
            {
                return;
            }

            if (HasExplicitSidRule(security, RestrictedSid))
            {
                RemoveAllExplicitRestrictedRules(security);
                info.SetAccessControl(security);
                security = info.GetAccessControl(AccessControlSections.Access);
            }

            security.AddAccessRule(desired);
            info.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to harden AegisX state directory '{StateDir}' against S-1-5-12 writes.", stateDirectory);
        }
    }

    private void ApplyWorkspaceAclLocked(ProjectWorkspace workspace, IReadOnlyCollection<ProjectWorkspace>? allWorkspaces = null)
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

        if (!DirectoryExistsOrAccessible(workspacePath) || !IsNtfsDirectory(workspacePath))
        {
            return;
        }

        try
        {
            var normRoot = WorkspacePathHierarchy.NormalizeComparablePath(workspacePath);
            var skippedDescendantPaths = GetSkippedDescendantPaths(normRoot, allWorkspaces);

            if (!workspace.EffectiveGuardAttached)
            {
                SyncGapTraversalAclsLocked(normRoot, workspace, isEffectiveGuardAttached: false, allWorkspaces);

                var dirInfoDetached = new DirectoryInfo(workspacePath);
                var securityDetached = dirInfoDetached.GetAccessControl(AccessControlSections.Access);
                if (HasExplicitSidRule(securityDetached, RestrictedSid))
                {
                    RemoveAllExplicitRestrictedRules(securityDetached);
                    ProjectFolderGuardWorker.SuppressInternalWritePath(workspacePath);
                    dirInfoDetached.SetAccessControl(securityDetached);
                }

                SyncTargetedCommandAclsLocked(
                    workspacePath,
                    new EffectiveNtfsPolicy(false, false, false, false, false, false, false, false),
                    skippedDescendantPaths);
                SyncMetadataFoldersLocked(workspacePath, allowMetadataRead: false);
                return;
            }

            var policy = ComputeEffectiveNtfsPolicy(workspace, allWorkspaces);
            var desiredRootRules = BuildDesiredRestrictedRules(policy);
            bool hasDesiredRootDeny = desiredRootRules.Count > 0;

            var dirInfo = new DirectoryInfo(workspacePath);
            var security = dirInfo.GetAccessControl(AccessControlSections.Access);

            if (HasInheritedRestrictedDeny(security))
            {
                desiredRootRules.Add(new FileSystemAccessRule(
                    RestrictedSid,
                    BuildAllowedMask(policy),
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            // Protect & allow .agent-rules/ BEFORE adding S-1-5-12 Deny ACEs on workspacePath
            // so inheritance never taints .agent-rules/ even transiently.
            if (hasDesiredRootDeny)
            {
                SyncMetadataFoldersLocked(workspacePath, allowMetadataRead: true);
            }

            bool rootNeedsUpdate = !HasExactRestrictedRules(security, desiredRootRules);
            bool strippedOldRootRules = false;

            if (rootNeedsUpdate && HasExplicitSidRule(security, RestrictedSid))
            {
                RemoveAllExplicitRestrictedRules(security);
                ProjectFolderGuardWorker.SuppressInternalWritePath(workspacePath);
                dirInfo.SetAccessControl(security);
                strippedOldRootRules = true;
            }

            if (policy.BlockListDir)
            {
                // When root itself will deny listing, reconcile targeted descendants before locking root.
                SyncTargetedCommandAclsLocked(workspacePath, policy, skippedDescendantPaths);
            }

            if (rootNeedsUpdate && desiredRootRules.Count > 0)
            {
                if (strippedOldRootRules)
                {
                    security = dirInfo.GetAccessControl(AccessControlSections.Access);
                }

                foreach (var rule in desiredRootRules)
                {
                    security.AddAccessRule(rule);
                }

                ProjectFolderGuardWorker.SuppressInternalWritePath(workspacePath);
                dirInfo.SetAccessControl(security);
            }

            if (!policy.BlockListDir)
            {
                // When root allows listing (including explicit parent-override Allow), apply root first so enumeration succeeds.
                SyncTargetedCommandAclsLocked(workspacePath, policy, skippedDescendantPaths);
            }

            if (!hasDesiredRootDeny)
            {
                SyncMetadataFoldersLocked(workspacePath, allowMetadataRead: false);
            }

            SyncGapTraversalAclsLocked(normRoot, workspace, isEffectiveGuardAttached: true, allWorkspaces);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to apply NTFS S-1-5-12 guardrails on workspace '{WorkspacePath}'.", workspacePath);
        }
    }

    private void ClearPathAclLocked(string canonicalPath, IReadOnlySet<string>? skippedDescendantPaths = null)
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

        if (!DirectoryExistsOrAccessible(workspacePath) || !IsNtfsDirectory(workspacePath))
        {
            return;
        }

        try
        {
            var normRoot = WorkspacePathHierarchy.NormalizeComparablePath(workspacePath);
            if (_appliedGapDirsByWorkspace.TryGetValue(normRoot, out var trackedGaps))
            {
                foreach (var gapDir in trackedGaps)
                {
                    SyncGapSingleDirAclLocked(gapDir, allowTraversal: false);
                }
                _appliedGapDirsByWorkspace.Remove(normRoot);
            }

            var dirInfo = new DirectoryInfo(workspacePath);
            var security = dirInfo.GetAccessControl(AccessControlSections.Access);
            if (HasExplicitSidRule(security, RestrictedSid))
            {
                RemoveAllExplicitRestrictedRules(security);
                ProjectFolderGuardWorker.SuppressInternalWritePath(workspacePath);
                dirInfo.SetAccessControl(security);
            }

            SyncTargetedCommandAclsLocked(
                workspacePath,
                new EffectiveNtfsPolicy(false, false, false, false, false, false, false, false),
                skippedDescendantPaths ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase));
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
                    if (!HasExactMetadataAllowRule(metaSecurity))
                    {
                        if (!metaSecurity.AreAccessRulesProtected)
                        {
                            metaSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
                            ProjectFolderGuardWorker.SuppressInternalWritePath(metaDir);
                            metaInfo.SetAccessControl(metaSecurity);
                            metaSecurity = metaInfo.GetAccessControl(AccessControlSections.Access);
                            hadRule = HasExplicitSidRule(metaSecurity, RestrictedSid);
                        }

                        if (hadRule)
                        {
                            RemoveAllExplicitRestrictedRules(metaSecurity);
                        }

                        metaSecurity.AddAccessRule(new FileSystemAccessRule(
                            RestrictedSid,
                            FileSystemRights.ReadData |
                            FileSystemRights.ListDirectory |
                            FileSystemRights.ReadAttributes |
                            FileSystemRights.ReadExtendedAttributes |
                            FileSystemRights.ReadPermissions,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                            PropagationFlags.None,
                            AccessControlType.Allow));
                        ProjectFolderGuardWorker.SuppressInternalWritePath(metaDir);
                        metaInfo.SetAccessControl(metaSecurity);
                    }
                }
                else if (hadRule || metaSecurity.AreAccessRulesProtected)
                {
                    RemoveAllExplicitRestrictedRules(metaSecurity);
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

    private sealed record EffectiveNtfsPolicy(
        bool BlockReadFile,
        bool BlockListDir,
        bool BlockSearchFile,
        bool BlockWriteFile,
        bool BlockDeleteFile,
        bool BlockEnvRead,
        bool BlockGitCommit,
        bool BlockDatabaseQuery);

    private EffectiveNtfsPolicy ComputeEffectiveNtfsPolicy(
        ProjectWorkspace workspace,
        IReadOnlyCollection<ProjectWorkspace>? allWorkspaces = null)
    {
        if (!workspace.EffectiveGuardAttached)
        {
            return new EffectiveNtfsPolicy(false, false, false, false, false, false, false, false);
        }

        var normalizedBasic = ToolActionMapper.NormalizeBasicRules(workspace.BasicRules)
            .ToDictionary(r => r.Tool, r => r.Decision, StringComparer.OrdinalIgnoreCase);
        var liveAgents = ResolveLiveAgentsInWorkspace(workspace, allWorkspaces);

        PolicyRuleDecision ResolveConfiguredAgentBasic(AgentConfig cfg, string tool, PolicyRuleDecision projectDecision)
        {
            if (!cfg.GuardAttached)
            {
                return PolicyRuleDecision.Allow;
            }

            if (!cfg.OverrideBasicRules)
            {
                return projectDecision;
            }

            var match = cfg.Permissions.FirstOrDefault(p =>
                string.Equals(ToolActionMapper.NormalizeTool(p.Tool), tool, StringComparison.OrdinalIgnoreCase));
            return match is not null
                ? ToolActionMapper.NormalizeBinaryDecision(match.Decision)
                : projectDecision;
        }

        PolicyRuleDecision ResolveLiveAgentBasic(DetectedAgentDto live, string tool, PolicyRuleDecision projectDecision)
        {
            var cfg = HardenedPolicyEvaluator.FindConfiguredAgent(
                workspace,
                live.MatchedAgentId,
                live.Name,
                live.ProcessName);
            return cfg is not null
                ? ResolveConfiguredAgentBasic(cfg, tool, projectDecision)
                : projectDecision;
        }

        bool IsUnanimousBlockBasic(string tool)
        {
            var projectDecision = normalizedBasic.TryGetValue(tool, out var dec)
                ? dec
                : PolicyRuleDecision.Allow;

            // When no discovery service is wired (isolated unit tests), preserve persisted-agent evaluation
            // when project baseline is Block while never applying folder-wide Deny when project baseline is Allow.
            if (_discoveryService is null)
            {
                if (projectDecision != PolicyRuleDecision.Block)
                {
                    return false;
                }

                return workspace.Agents.Count == 0 ||
                       workspace.Agents.All(a => ResolveConfiguredAgentBasic(a, tool, projectDecision) == PolicyRuleDecision.Block);
            }

            // Fall back to project Basic Rules strictly when 0 live agents are running in this folder.
            if (liveAgents.Count == 0)
            {
                return projectDecision == PolicyRuleDecision.Block;
            }

            // If ANY live agent resolves a Basic Rule to Allow, leave folder-wide NTFS open
            // (per-PID policy enforces Block for other agents). If ALL live agents resolve Block,
            // enforce S-1-5-12 Deny at NTFS regardless of whether project baseline was Allow or Block.
            return liveAgents.All(live => ResolveLiveAgentBasic(live, tool, projectDecision) == PolicyRuleDecision.Block);
        }

        bool IsUnanimousBlockCommand(string tool)
        {
            if (workspace.Agents.Count == 0)
            {
                return false;
            }

            return workspace.Agents.All(a =>
            {
                if (!a.GuardAttached)
                {
                    return false;
                }

                var perm = a.Permissions.FirstOrDefault(p =>
                    string.Equals(ToolActionMapper.NormalizeTool(p.Tool), tool, StringComparison.OrdinalIgnoreCase));
                return perm is not null && perm.Decision == PolicyRuleDecision.Block;
            });
        }

        return new EffectiveNtfsPolicy(
            BlockReadFile: IsUnanimousBlockBasic(ToolActionMapper.ReadFile),
            BlockListDir: IsUnanimousBlockBasic(ToolActionMapper.ListDirectory),
            BlockSearchFile: IsUnanimousBlockBasic(ToolActionMapper.SearchFile),
            BlockWriteFile: IsUnanimousBlockCommand(ToolActionMapper.WriteFile),
            BlockDeleteFile: IsUnanimousBlockCommand(ToolActionMapper.DeleteFile),
            BlockEnvRead: IsUnanimousBlockCommand(ToolActionMapper.EnvRead),
            BlockGitCommit: IsUnanimousBlockCommand(ToolActionMapper.GitCommit),
            BlockDatabaseQuery: IsUnanimousBlockCommand(ToolActionMapper.DatabaseQuery));
    }

    private IReadOnlyList<DetectedAgentDto> ResolveLiveAgentsInWorkspace(
        ProjectWorkspace workspace,
        IReadOnlyCollection<ProjectWorkspace>? allWorkspaces)
    {
        if (_discoveryService is null)
        {
            return Array.Empty<DetectedAgentDto>();
        }

        var snapshot = _discoveryService.GetCachedSnapshot();
        if (snapshot.Agents.Count == 0)
        {
            return Array.Empty<DetectedAgentDto>();
        }

        var normWs = WorkspacePathHierarchy.NormalizeComparablePath(workspace.Path);
        var matched = new List<DetectedAgentDto>();
        foreach (var live in snapshot.Agents)
        {
            if (live.IsMcpServer)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(live.MatchedWorkspaceId))
            {
                if (string.Equals(live.MatchedWorkspaceId, workspace.Id, StringComparison.OrdinalIgnoreCase))
                {
                    matched.Add(live);
                }

                continue;
            }

            var candidatePath = !string.IsNullOrWhiteSpace(live.ProjectPath)
                ? live.ProjectPath
                : live.WorkingDirectory;
            if (string.IsNullOrWhiteSpace(candidatePath))
            {
                continue;
            }

            if (allWorkspaces is { Count: > 0 })
            {
                var mostSpecific = WorkspacePathHierarchy.ResolveMostSpecificWorkspace(allWorkspaces, candidatePath);
                if (mostSpecific is not null &&
                    string.Equals(mostSpecific.Id, workspace.Id, StringComparison.OrdinalIgnoreCase))
                {
                    matched.Add(live);
                }
            }
            else if (!string.IsNullOrEmpty(normWs))
            {
                var normCandidate = WorkspacePathHierarchy.NormalizeComparablePath(candidatePath);
                if (string.Equals(normCandidate, normWs, StringComparison.OrdinalIgnoreCase) ||
                    normCandidate.StartsWith($"{normWs}\\", StringComparison.OrdinalIgnoreCase))
                {
                    matched.Add(live);
                }
            }
        }

        return matched;
    }

    private static List<FileSystemAccessRule> BuildDesiredRestrictedRules(EffectiveNtfsPolicy policy)
    {
        var rules = new List<FileSystemAccessRule>(5);
        const FileSystemRights metadataRights =
            FileSystemRights.ReadAttributes |
            FileSystemRights.ReadExtendedAttributes |
            FileSystemRights.ReadPermissions;

        bool blockFileMetadata = policy.BlockReadFile && (policy.BlockListDir || policy.BlockSearchFile);

        if (policy.BlockListDir)
        {
            rules.Add(new FileSystemAccessRule(
                RestrictedSid,
                FileSystemRights.ListDirectory,
                InheritanceFlags.ContainerInherit,
                PropagationFlags.None,
                AccessControlType.Deny));

            rules.Add(new FileSystemAccessRule(
                RestrictedSid,
                metadataRights,
                InheritanceFlags.ContainerInherit,
                PropagationFlags.InheritOnly,
                AccessControlType.Deny));
        }

        FileSystemRights fileDenyRights = 0;
        if (policy.BlockReadFile)
        {
            fileDenyRights |= FileSystemRights.ReadData;
        }
        if (blockFileMetadata)
        {
            fileDenyRights |= metadataRights;
        }

        if (fileDenyRights != 0)
        {
            rules.Add(new FileSystemAccessRule(
                RestrictedSid,
                fileDenyRights,
                InheritanceFlags.ObjectInherit,
                PropagationFlags.InheritOnly,
                AccessControlType.Deny));
        }

        if (policy.BlockWriteFile)
        {
            rules.Add(new FileSystemAccessRule(
                RestrictedSid,
                FileSystemRights.WriteData |
                FileSystemRights.AppendData |
                FileSystemRights.CreateFiles |
                FileSystemRights.CreateDirectories |
                FileSystemRights.WriteAttributes |
                FileSystemRights.WriteExtendedAttributes,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Deny));
        }

        if (policy.BlockDeleteFile)
        {
            rules.Add(new FileSystemAccessRule(
                RestrictedSid,
                FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Deny));
        }

        return rules;
    }

    private static FileSystemRights BuildAllowedMask(EffectiveNtfsPolicy policy)
    {
        var allowed = FileSystemRights.Traverse | FileSystemRights.Synchronize;
        if (!policy.BlockReadFile)
        {
            allowed |= FileSystemRights.ReadData;
        }

        if (!policy.BlockListDir)
        {
            allowed |= FileSystemRights.ListDirectory;
        }

        bool metadataBlocked = policy.BlockListDir || (policy.BlockReadFile && policy.BlockSearchFile);
        if (!policy.BlockSearchFile || !metadataBlocked)
        {
            allowed |= FileSystemRights.ReadAttributes |
                       FileSystemRights.ReadExtendedAttributes |
                       FileSystemRights.ReadPermissions;
        }

        if (!policy.BlockWriteFile)
        {
            allowed |= FileSystemRights.WriteData |
                       FileSystemRights.AppendData |
                       FileSystemRights.CreateFiles |
                       FileSystemRights.CreateDirectories |
                       FileSystemRights.WriteAttributes |
                       FileSystemRights.WriteExtendedAttributes;
        }

        if (!policy.BlockDeleteFile)
        {
            allowed |= FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
        }

        return allowed;
    }

    private void SyncTargetedCommandAclsLocked(
        string workspacePath,
        EffectiveNtfsPolicy policy,
        IReadOnlySet<string> skippedDescendantPaths)
    {
        SyncGitCommitAclsLocked(workspacePath, policy.BlockGitCommit, skippedDescendantPaths);

        foreach (var filePath in EnumerateTargetedWorkspaceFiles(workspacePath, skippedDescendantPaths))
        {
            var fileName = Path.GetFileName(filePath);
            if (ToolActionMapper.IsProtectedEnvSecretFileName(fileName))
            {
                const FileSystemRights envRights =
                    FileSystemRights.ReadData |
                    FileSystemRights.ReadAttributes |
                    FileSystemRights.ReadExtendedAttributes;
                SyncSingleFileDenyRule(filePath, envRights, applyDeny: policy.BlockEnvRead);
            }
            else if (ToolActionMapper.IsLocalDatabaseFileName(fileName))
            {
                const FileSystemRights dbRights =
                    FileSystemRights.ReadData |
                    FileSystemRights.WriteData |
                    FileSystemRights.ReadAttributes;
                SyncSingleFileDenyRule(filePath, dbRights, applyDeny: policy.BlockDatabaseQuery);
            }
        }
    }

    private void SyncGitCommitAclsLocked(
        string workspacePath,
        bool blockGitCommit,
        IReadOnlySet<string> skippedDescendantPaths)
    {
        var gitDir = Path.Combine(workspacePath, ".git");
        if (!Directory.Exists(gitDir) ||
            skippedDescendantPaths.Contains(WorkspacePathHierarchy.NormalizeComparablePath(gitDir)))
        {
            return;
        }

        const FileSystemRights gitWriteRights =
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.CreateFiles |
            FileSystemRights.CreateDirectories |
            FileSystemRights.Delete;

        foreach (var sub in GitCommitTargetSubdirectories)
        {
            var subPath = Path.Combine(gitDir, sub);
            if (!Directory.Exists(subPath))
            {
                continue;
            }

            try
            {
                var info = new DirectoryInfo(subPath);
                var sec = info.GetAccessControl(AccessControlSections.Access);
                var desired = blockGitCommit
                    ? new[]
                    {
                        new FileSystemAccessRule(
                            RestrictedSid,
                            gitWriteRights,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                            PropagationFlags.None,
                            AccessControlType.Deny)
                    }
                    : Array.Empty<FileSystemAccessRule>();

                if (HasExactRestrictedRules(sec, desired))
                {
                    continue;
                }

                if (HasExplicitSidRule(sec, RestrictedSid))
                {
                    RemoveAllExplicitRestrictedRules(sec);
                    ProjectFolderGuardWorker.SuppressInternalWritePath(subPath);
                    info.SetAccessControl(sec);
                    sec = info.GetAccessControl(AccessControlSections.Access);
                }

                if (desired.Length > 0)
                {
                    sec.AddAccessRule(desired[0]);
                    ProjectFolderGuardWorker.SuppressInternalWritePath(subPath);
                    info.SetAccessControl(sec);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Unable to sync NTFS git_commit ACL on '{SubPath}'.", subPath);
            }
        }

        var commitEditMsg = Path.Combine(gitDir, "COMMIT_EDITMSG");
        if (File.Exists(commitEditMsg))
        {
            SyncSingleFileDenyRule(
                commitEditMsg,
                FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete,
                applyDeny: blockGitCommit);
        }
    }

    private void SyncSingleFileDenyRule(string filePath, FileSystemRights rights, bool applyDeny)
    {
        try
        {
            var info = new FileInfo(filePath);
            var sec = info.GetAccessControl(AccessControlSections.Access);
            var desired = applyDeny
                ? new FileSystemAccessRule(
                    RestrictedSid,
                    rights,
                    InheritanceFlags.None,
                    PropagationFlags.None,
                    AccessControlType.Deny)
                : null;

            bool hasExact = false;
            int count = 0;
            var rules = sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
            foreach (AuthorizationRule rule in rules)
            {
                if (!rule.IdentityReference.Equals(RestrictedSid) || rule is not FileSystemAccessRule fsRule)
                {
                    continue;
                }

                count++;
                if (desired is not null &&
                    fsRule.AccessControlType == AccessControlType.Deny &&
                    fsRule.FileSystemRights == desired.FileSystemRights &&
                    fsRule.InheritanceFlags == InheritanceFlags.None &&
                    fsRule.PropagationFlags == PropagationFlags.None)
                {
                    hasExact = true;
                }
                else
                {
                    hasExact = false;
                    break;
                }
            }

            if ((desired is null && count == 0) || (desired is not null && hasExact && count == 1))
            {
                return;
            }

            if (count > 0)
            {
                RemoveAllExplicitRestrictedRules(sec);
                ProjectFolderGuardWorker.SuppressInternalWritePath(filePath);
                info.SetAccessControl(sec);
                sec = info.GetAccessControl(AccessControlSections.Access);
            }

            if (desired is not null)
            {
                sec.AddAccessRule(desired);
                ProjectFolderGuardWorker.SuppressInternalWritePath(filePath);
                info.SetAccessControl(sec);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to sync NTFS S-1-5-12 ACL on file '{FilePath}'.", filePath);
        }
    }

    private static IEnumerable<string> EnumerateTargetedWorkspaceFiles(
        string workspacePath,
        IReadOnlySet<string> skippedDescendantPaths)
    {
        var pendingDirs = new Stack<string>();
        pendingDirs.Push(workspacePath);

        while (pendingDirs.Count > 0)
        {
            var dir = pendingDirs.Pop();

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir);
            }
            catch
            {
                continue;
            }

            foreach (var file in files)
            {
                var name = Path.GetFileName(file);
                if (ToolActionMapper.IsProtectedEnvSecretFileName(name) ||
                    ToolActionMapper.IsLocalDatabaseFileName(name))
                {
                    yield return file;
                }
            }

            IEnumerable<string> subdirs;
            try
            {
                subdirs = Directory.EnumerateDirectories(dir);
            }
            catch
            {
                continue;
            }

            foreach (var subdir in subdirs)
            {
                var dirName = Path.GetFileName(subdir);
                if (string.IsNullOrEmpty(dirName) || SkippedScanDirectories.Contains(dirName))
                {
                    continue;
                }

                var normSubdir = WorkspacePathHierarchy.NormalizeComparablePath(subdir);
                if (skippedDescendantPaths.Contains(normSubdir))
                {
                    continue;
                }

                try
                {
                    if ((File.GetAttributes(subdir) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                pendingDirs.Push(subdir);
            }
        }
    }

    private static HashSet<string> GetSkippedDescendantPaths(
        string normalizedWorkspaceRoot,
        IReadOnlyCollection<ProjectWorkspace>? allWorkspaces)
    {
        var skipped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (allWorkspaces is null || allWorkspaces.Count == 0 || string.IsNullOrWhiteSpace(normalizedWorkspaceRoot))
        {
            return skipped;
        }

        foreach (var candidate in allWorkspaces)
        {
            var normCandidate = WorkspacePathHierarchy.NormalizeComparablePath(candidate.Path);
            if (!string.IsNullOrEmpty(normCandidate) &&
                WorkspacePathHierarchy.IsStrictAncestorPath(normalizedWorkspaceRoot, normCandidate))
            {
                skipped.Add(normCandidate);
            }
        }

        return skipped;
    }

    private void SyncGapTraversalAclsLocked(
        string normalizedRoot,
        ProjectWorkspace workspace,
        bool isEffectiveGuardAttached,
        IReadOnlyCollection<ProjectWorkspace>? allWorkspaces)
    {
        var allCandidateGapDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_appliedGapDirsByWorkspace.TryGetValue(normalizedRoot, out var previousGapDirs))
        {
            allCandidateGapDirs.UnionWith(previousGapDirs);
        }

        var desiredGapDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (allWorkspaces is { Count: > 0 })
        {
            var registeredRoots = allWorkspaces
                .Select(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path))
                .Where(p => !string.IsNullOrEmpty(p))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var desc in WorkspacePathHierarchy.GetStrictDescendants(allWorkspaces, normalizedRoot))
            {
                var descPolicy = ComputeEffectiveNtfsPolicy(desc, allWorkspaces);
                bool descAllowsReadListSearch =
                    !desc.EffectiveGuardAttached ||
                    !descPolicy.BlockReadFile ||
                    !descPolicy.BlockListDir ||
                    !descPolicy.BlockSearchFile;

                var cursor = WorkspacePathHierarchy.NormalizeComparablePath(Path.GetDirectoryName(WorkspacePathHierarchy.NormalizeComparablePath(desc.Path)));
                while (!string.IsNullOrEmpty(cursor) &&
                       WorkspacePathHierarchy.IsStrictAncestorPath(normalizedRoot, cursor))
                {
                    if (!registeredRoots.Contains(cursor))
                    {
                        allCandidateGapDirs.Add(cursor);
                        if (isEffectiveGuardAttached && descAllowsReadListSearch)
                        {
                            desiredGapDirs.Add(cursor);
                        }
                    }

                    cursor = WorkspacePathHierarchy.NormalizeComparablePath(Path.GetDirectoryName(cursor));
                }
            }
        }

        foreach (var staleGapDir in allCandidateGapDirs)
        {
            if (!desiredGapDirs.Contains(staleGapDir))
            {
                SyncGapSingleDirAclLocked(staleGapDir, allowTraversal: false);
            }
        }

        foreach (var desiredGapDir in desiredGapDirs)
        {
            SyncGapSingleDirAclLocked(desiredGapDir, allowTraversal: true);
        }

        if (desiredGapDirs.Count > 0)
        {
            _appliedGapDirsByWorkspace[normalizedRoot] = desiredGapDirs;
        }
        else
        {
            _appliedGapDirsByWorkspace.Remove(normalizedRoot);
        }
    }

    private void ClearAllGapTraversalAclsLocked(IReadOnlyCollection<ProjectWorkspace> workspaces)
    {
        var gapDirsToClear = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var tracked in _appliedGapDirsByWorkspace.Values)
        {
            gapDirsToClear.UnionWith(tracked);
        }

        var registeredRoots = workspaces
            .Select(w => WorkspacePathHierarchy.NormalizeComparablePath(w.Path))
            .Where(p => !string.IsNullOrEmpty(p))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var ws in workspaces)
        {
            var normRoot = WorkspacePathHierarchy.NormalizeComparablePath(ws.Path);
            if (string.IsNullOrEmpty(normRoot))
            {
                continue;
            }

            foreach (var desc in WorkspacePathHierarchy.GetStrictDescendants(workspaces, normRoot))
            {
                var cursor = WorkspacePathHierarchy.NormalizeComparablePath(Path.GetDirectoryName(WorkspacePathHierarchy.NormalizeComparablePath(desc.Path)));
                while (!string.IsNullOrEmpty(cursor) &&
                       WorkspacePathHierarchy.IsStrictAncestorPath(normRoot, cursor))
                {
                    if (!registeredRoots.Contains(cursor))
                    {
                        gapDirsToClear.Add(cursor);
                    }

                    cursor = WorkspacePathHierarchy.NormalizeComparablePath(Path.GetDirectoryName(cursor));
                }
            }
        }

        foreach (var gapDir in gapDirsToClear.OrderByDescending(p => p.Length))
        {
            SyncGapSingleDirAclLocked(gapDir, allowTraversal: false);
        }

        _appliedGapDirsByWorkspace.Clear();
    }

    private void SyncGapSingleDirAclLocked(string gapDir, bool allowTraversal)
    {
        if (!DirectoryExistsOrAccessible(gapDir) || !IsNtfsDirectory(gapDir))
        {
            return;
        }

        try
        {
            var dirInfo = new DirectoryInfo(gapDir);
            var security = dirInfo.GetAccessControl(AccessControlSections.Access);

            if (!allowTraversal)
            {
                if (HasExplicitSidRule(security, RestrictedSid))
                {
                    RemoveAllExplicitRestrictedRules(security);
                    ProjectFolderGuardWorker.SuppressInternalWritePath(gapDir);
                    dirInfo.SetAccessControl(security);
                }

                return;
            }

            var desired = new FileSystemAccessRule(
                RestrictedSid,
                FileSystemRights.Traverse | FileSystemRights.ReadAttributes,
                InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow);

            if (HasExactRestrictedRules(security, [desired]))
            {
                return;
            }

            if (HasExplicitSidRule(security, RestrictedSid))
            {
                RemoveAllExplicitRestrictedRules(security);
                ProjectFolderGuardWorker.SuppressInternalWritePath(gapDir);
                dirInfo.SetAccessControl(security);
                security = dirInfo.GetAccessControl(AccessControlSections.Access);
            }

            security.AddAccessRule(desired);
            ProjectFolderGuardWorker.SuppressInternalWritePath(gapDir);
            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to sync unregistered gap directory traversal ACL on '{GapDir}'.", gapDir);
        }
    }

    private static bool HasExactRestrictedRules(
        DirectorySecurity security,
        IReadOnlyList<FileSystemAccessRule> desiredRules)
    {
        var actualRules = new List<FileSystemAccessRule>();
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (!rule.IdentityReference.Equals(RestrictedSid) || rule is not FileSystemAccessRule fsRule)
            {
                continue;
            }

            actualRules.Add(fsRule);
        }

        if (actualRules.Count != desiredRules.Count)
        {
            return false;
        }

        foreach (var desired in desiredRules)
        {
            bool matched = actualRules.Any(actual =>
                actual.FileSystemRights == desired.FileSystemRights &&
                actual.InheritanceFlags == desired.InheritanceFlags &&
                actual.PropagationFlags == desired.PropagationFlags &&
                actual.AccessControlType == desired.AccessControlType);
            if (!matched)
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasInheritedRestrictedDeny(DirectorySecurity security)
    {
        var inheritedRules = security.GetAccessRules(includeExplicit: false, includeInherited: true, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in inheritedRules)
        {
            if (rule.IdentityReference.Equals(RestrictedSid) &&
                rule is FileSystemAccessRule { AccessControlType: AccessControlType.Deny })
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasExactMetadataAllowRule(DirectorySecurity security)
    {
        if (!security.AreAccessRulesProtected)
        {
            return false;
        }

        const FileSystemRights expectedRights =
            FileSystemRights.ReadData |
            FileSystemRights.ListDirectory |
            FileSystemRights.ReadAttributes |
            FileSystemRights.ReadExtendedAttributes |
            FileSystemRights.ReadPermissions;

        bool foundAllow = false;
        int explicitCount = 0;
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (!rule.IdentityReference.Equals(RestrictedSid) || rule is not FileSystemAccessRule fsRule)
            {
                continue;
            }

            explicitCount++;
            if (fsRule.AccessControlType == AccessControlType.Allow &&
                (fsRule.FileSystemRights & expectedRights) == expectedRights &&
                fsRule.InheritanceFlags == (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit) &&
                fsRule.PropagationFlags == PropagationFlags.None)
            {
                foundAllow = true;
            }
            else
            {
                return false;
            }
        }

        return foundAllow && explicitCount == 1;
    }

    private static void RemoveAllExplicitRestrictedRules(FileSystemSecurity security)
    {
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (AuthorizationRule rule in rules)
        {
            if (rule.IdentityReference.Equals(RestrictedSid) && rule is FileSystemAccessRule fsRule)
            {
                security.RemoveAccessRuleSpecific(fsRule);
            }
        }

        security.PurgeAccessRules(RestrictedSid);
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

    private static bool DirectoryExistsOrAccessible(string path)
    {
        if (Directory.Exists(path))
        {
            return true;
        }

        try
        {
            _ = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch
        {
            return false;
        }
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
