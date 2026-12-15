using AegisX.Models;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;

namespace AegisX.Services;

/// <summary>
/// Persists per-project guardrail configurations and FutureAccessList tokens using a
/// DPAPI-sealed 256-bit master key, HKDF-SHA256 + AES-256-GCM encryption, and a
/// single persistent DPAPI-protected HMAC-SHA256 integrity manifest over canonical JSON digests.
/// </summary>
public sealed class SecureGuardrailStore : IDisposable
{
    private const int CurrentManifestVersion = 4;
    private static readonly byte[] MagicV1 = "AEGX1"u8.ToArray();
    private static readonly byte[] MagicV2 = "AEGX2"u8.ToArray();
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] DpapiEntropy = Utf8NoBom.GetBytes("AegisX.GuardrailStore.v1");
    private static readonly byte[] HmacDpapiEntropy = Utf8NoBom.GetBytes("AegisX.VaultHmac.v1");
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> ProcessVaultLocks = new(StringComparer.OrdinalIgnoreCase);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _baseDirectory;
    private readonly string _projectsDirectory;
    private readonly string _indexFilePath;
    private readonly string _masterKeyFilePath;
    private readonly string _hmacKeyFilePath;
    private readonly string _manifestFilePath;
    private readonly string _crossProcessMutexName;
    private readonly SemaphoreSlim _processVaultLock;
    private byte[]? _cachedMasterKey;
    private byte[]? _cachedHmacKey;
    private bool _disposed;

    public SecureGuardrailStore(string? rootDirectory = null)
    {
        var resolvedRoot = !string.IsNullOrWhiteSpace(rootDirectory)
            ? Environment.ExpandEnvironmentVariables(rootDirectory).Trim()
            : Path.Combine(GetPortableLocalAppDataDirectory(), "AegisX", "guardrails");

        _baseDirectory = NormalizeCanonicalWorkspacePath(resolvedRoot);
        if (string.IsNullOrWhiteSpace(_baseDirectory))
        {
            _baseDirectory = resolvedRoot;
        }

        _projectsDirectory = Path.Combine(_baseDirectory, "projects");
        _indexFilePath = Path.Combine(_baseDirectory, "workspaces.index.aegisx");
        _masterKeyFilePath = Path.Combine(_baseDirectory, "vault.key.aegisx");
        _hmacKeyFilePath = Path.Combine(_baseDirectory, "vault.hmac.key.aegisx");
        _manifestFilePath = Path.Combine(_baseDirectory, "vault.manifest.aegisx");

        var vaultHash = Convert.ToHexString(SHA256.HashData(Utf8NoBom.GetBytes(_baseDirectory.ToUpperInvariant())))[..16];
        _crossProcessMutexName = $@"Local\AegisX.Vault.{vaultHash}";
        _processVaultLock = ProcessVaultLocks.GetOrAdd(_baseDirectory.ToUpperInvariant(), static _ => new SemaphoreSlim(1, 1));
    }

    public string StorageDirectory => _baseDirectory;

    /// <summary>
    /// Pre-loads or initializes the DPAPI-protected encryption & HMAC keys and upgrades any
    /// verified legacy file-hash manifest to canonical v2 format so subsequent saves complete cleanly.
    /// </summary>
    public void WarmUp()
    {
        using var vaultLock = AcquireVaultLock();
        _ = GetOrCreateMasterKey();
        if (VerifyAndLoadLocked(out _, out _, upgradeLegacyManifest: true))
        {
            _ = GetOrCreateHmacKey();
        }
    }

    public bool VerifyIntegrity(out string? error)
    {
        using var vaultLock = AcquireVaultLock();
        return VerifyAndLoadLocked(out _, out error, upgradeLegacyManifest: false);
    }

    public bool TryLoadAllProjectsVerified(out IReadOnlyList<ProjectWorkspace> projects, out string? error)
    {
        using var vaultLock = AcquireVaultLock();
        return VerifyAndLoadLocked(out projects, out error, upgradeLegacyManifest: false);
    }

    public IReadOnlyList<ProjectWorkspace> LoadAllProjects()
    {
        using var vaultLock = AcquireVaultLock();
        return VerifyAndLoadLocked(out var projects, out _, upgradeLegacyManifest: false)
            ? projects
            : [];
    }

    public ProjectWorkspace? LoadProject(string workspaceId)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
            return null;

        using var vaultLock = AcquireVaultLock();
        if (!VerifyAndLoadLocked(out var projects, out _, upgradeLegacyManifest: false))
            return null;

        return projects.FirstOrDefault(p => string.Equals(p.Id, workspaceId, StringComparison.OrdinalIgnoreCase));
    }

    public void SaveAllProjects(IEnumerable<ProjectWorkspace> workspaces)
    {
        ArgumentNullException.ThrowIfNull(workspaces);

        using var vaultLock = AcquireVaultLock();
        EnsureDirectories();
        var list = workspaces
            .Select(ws => CanonicalizeWorkspace(ws, includeOverrideBasicRules: true))
            .GroupBy(w => w.Id, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.Last())
            .ToList();

        foreach (var ws in list)
        {
            SaveProjectRecordInternal(ws);
        }

        WriteIndexInternal(list.Select(w => w.Id).ToList());
        SealManifestLocked(list);
    }

    public void SaveProject(ProjectWorkspace workspace)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        using var vaultLock = AcquireVaultLock();
        EnsureDirectories();
        var canonical = CanonicalizeWorkspace(workspace, includeOverrideBasicRules: true);
        var projectPath = GetProjectFilePath(canonical.Id);

        var backups = new Dictionary<string, byte[]?>(StringComparer.OrdinalIgnoreCase)
        {
            [projectPath] = File.Exists(projectPath) ? File.ReadAllBytes(projectPath) : null,
            [_indexFilePath] = File.Exists(_indexFilePath) ? File.ReadAllBytes(_indexFilePath) : null,
            [_manifestFilePath] = File.Exists(_manifestFilePath) ? File.ReadAllBytes(_manifestFilePath) : null
        };

        try
        {
            bool hasExistingVault = File.Exists(_indexFilePath) || File.Exists(_manifestFilePath);
            IReadOnlyList<ProjectWorkspace> existingVerified = [];
            int existingVersion = hasExistingVault ? ReadManifestVersionLocked() : CurrentManifestVersion;

            if (hasExistingVault && existingVersion < CurrentManifestVersion)
            {
                if (!VerifyAndLoadLocked(out existingVerified, out var existingErr, upgradeLegacyManifest: false))
                {
                    throw new CryptographicException(existingErr ?? "Guardrail vault integrity verification failed.");
                }
            }

            var index = backups[_indexFilePath] is not null
                ? ReadEncryptedStrict<WorkspaceIndexRecord>(_indexFilePath, "index") ?? new WorkspaceIndexRecord()
                : new WorkspaceIndexRecord();

            // Safeguard: when upgrading an existing pre-v4 vault to v4 inside SaveProject,
            // persist all verified existing projects in normalized v4 form before sealing the v4 manifest
            // so a v4 manifest never contains stale v3 project records/hashes.
            if (hasExistingVault && existingVersion < CurrentManifestVersion)
            {
                foreach (var existingWs in existingVerified)
                {
                    if (string.Equals(existingWs.Id, canonical.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var existingPath = GetProjectFilePath(existingWs.Id);
                    if (!backups.ContainsKey(existingPath))
                    {
                        backups[existingPath] = File.Exists(existingPath) ? File.ReadAllBytes(existingPath) : null;
                    }

                    SaveProjectRecordInternal(CanonicalizeWorkspace(existingWs, includeOverrideBasicRules: true));
                }
            }

            SaveProjectRecordInternal(canonical);

            if (!index.WorkspaceIds.Contains(canonical.Id, StringComparer.OrdinalIgnoreCase))
            {
                index.WorkspaceIds.Add(canonical.Id);
                WriteIndexInternal(index.WorkspaceIds);
            }

            var allLoaded = LoadIndexedProjectsStrictLockedRaw(index);
            SealManifestLocked(allLoaded);
        }
        catch
        {
            foreach (var (path, previousBytes) in backups)
            {
                RestoreFileState(path, previousBytes);
            }
            throw;
        }
    }

    public void DeleteProject(string workspaceId)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
            return;

        using var vaultLock = AcquireVaultLock();
        var projectPath = GetProjectFilePath(workspaceId);
        var backups = new Dictionary<string, byte[]?>(StringComparer.OrdinalIgnoreCase)
        {
            [projectPath] = File.Exists(projectPath) ? File.ReadAllBytes(projectPath) : null,
            [_indexFilePath] = File.Exists(_indexFilePath) ? File.ReadAllBytes(_indexFilePath) : null,
            [_manifestFilePath] = File.Exists(_manifestFilePath) ? File.ReadAllBytes(_manifestFilePath) : null
        };

        try
        {
            bool hasExistingVault = File.Exists(_indexFilePath) || File.Exists(_manifestFilePath);
            IReadOnlyList<ProjectWorkspace> existingVerified = [];
            int existingVersion = CurrentManifestVersion;
            if (hasExistingVault)
            {
                if (!VerifyAndLoadLocked(out existingVerified, out var existingErr, upgradeLegacyManifest: false))
                {
                    throw new CryptographicException(existingErr ?? "Guardrail vault integrity verification failed.");
                }

                existingVersion = ReadManifestVersionLocked();
            }

            if (File.Exists(projectPath))
                File.Delete(projectPath);

            WorkspaceIndexRecord index;
            if (File.Exists(_indexFilePath))
            {
                index = ReadEncryptedStrict<WorkspaceIndexRecord>(_indexFilePath, "index") ?? new WorkspaceIndexRecord();
                if (index.WorkspaceIds.RemoveAll(id => string.Equals(id, workspaceId, StringComparison.OrdinalIgnoreCase)) > 0)
                {
                    WriteIndexInternal(index.WorkspaceIds);
                }
            }
            else
            {
                index = new WorkspaceIndexRecord();
            }

            if (File.Exists(_manifestFilePath) || File.Exists(_hmacKeyFilePath))
            {
                if (hasExistingVault && existingVersion < CurrentManifestVersion)
                {
                    foreach (var remaining in existingVerified)
                    {
                        if (string.Equals(remaining.Id, workspaceId, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        var remPath = GetProjectFilePath(remaining.Id);
                        if (!backups.ContainsKey(remPath))
                        {
                            backups[remPath] = File.Exists(remPath) ? File.ReadAllBytes(remPath) : null;
                        }

                        SaveProjectRecordInternal(CanonicalizeWorkspace(remaining, includeOverrideBasicRules: true));
                    }
                }

                var allLoaded = LoadIndexedProjectsStrictLockedRaw(index);
                SealManifestLocked(allLoaded);
            }
        }
        catch
        {
            foreach (var (path, previousBytes) in backups)
            {
                RestoreFileState(path, previousBytes);
            }
            throw;
        }
    }

    public void Dispose()
    {
        using var vaultLock = AcquireVaultLock();
        if (_disposed) return;
        _disposed = true;
        if (_cachedMasterKey is not null)
        {
            CryptographicOperations.ZeroMemory(_cachedMasterKey);
            _cachedMasterKey = null;
        }
        if (_cachedHmacKey is not null)
        {
            CryptographicOperations.ZeroMemory(_cachedHmacKey);
            _cachedHmacKey = null;
        }
    }

    private VaultLockScope AcquireVaultLock()
    {
        _processVaultLock.Wait();
        Mutex? crossProcessMutex = null;
        bool holdsMutex = false;

        try
        {
            if (OperatingSystem.IsWindows())
            {
                crossProcessMutex = new Mutex(initiallyOwned: false, _crossProcessMutexName);
                try
                {
                    holdsMutex = crossProcessMutex.WaitOne();
                }
                catch (AbandonedMutexException)
                {
                    // Previous process terminated abnormally; lock ownership is now transferred safely to us.
                    holdsMutex = true;
                }
            }

            return new VaultLockScope(_processVaultLock, crossProcessMutex, holdsMutex);
        }
        catch
        {
            if (holdsMutex)
            {
                try { crossProcessMutex?.ReleaseMutex(); } catch { }
            }
            crossProcessMutex?.Dispose();
            _processVaultLock.Release();
            throw;
        }
    }

    private sealed class VaultLockScope(SemaphoreSlim semaphore, Mutex? mutex, bool holdsMutex) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0)
            {
                return;
            }

            try
            {
                if (holdsMutex)
                {
                    try { mutex?.ReleaseMutex(); } catch { }
                }
                mutex?.Dispose();
            }
            finally
            {
                semaphore.Release();
            }
        }
    }

    private static void RestoreFileState(string path, byte[]? previousBytes)
    {
        try
        {
            if (previousBytes is null)
            {
                if (File.Exists(path))
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                    File.Delete(path);
                }
            }
            else
            {
                WriteAtomicFile(path, previousBytes);
            }
        }
        catch
        {
            // Best-effort rollback recovery.
        }
    }

    private bool VerifyAndLoadLocked(
        out IReadOnlyList<ProjectWorkspace> projects,
        out string? error,
        bool upgradeLegacyManifest)
    {
        bool hasIndex = File.Exists(_indexFilePath);
        bool hasManifest = File.Exists(_manifestFilePath);
        bool hasHmacKey = File.Exists(_hmacKeyFilePath);

        if (!hasIndex && !hasManifest)
        {
            if (Directory.Exists(_projectsDirectory) &&
                Directory.EnumerateFiles(_projectsDirectory, "*.aegisx").Any())
            {
                projects = [];
                error = "Orphan guardrail files detected without an index or signed manifest.";
                return false;
            }

            projects = [];
            error = null;
            return true;
        }

        try
        {
            if (!hasIndex)
            {
                projects = [];
                error = "Guardrail workspace index file is missing.";
                return false;
            }

            var index = ReadEncryptedStrict<WorkspaceIndexRecord>(_indexFilePath, "index");
            if (index is null)
            {
                projects = [];
                error = "Guardrail workspace index failed decryption or integrity validation.";
                return false;
            }

            var loaded = LoadIndexedProjectsStrictLockedRaw(index);

            if (!hasManifest)
            {
                if (hasHmacKey)
                {
                    projects = [];
                    error = "Guardrail HMAC integrity manifest was deleted externally.";
                    return false;
                }

                // Legacy migration from older store without manifest: index + every project decrypted and authenticated cleanly via AES-GCM.
                foreach (var ws in loaded)
                {
                    NormalizeLegacyWorkspacePostVerify(ws);
                }
                if (upgradeLegacyManifest)
                {
                    UpgradeAndSealVerifiedProjectsLocked(loaded);
                }
                projects = loaded;
                error = null;
                return true;
            }

            if (!hasHmacKey)
            {
                projects = [];
                error = "Guardrail HMAC sealing key is missing.";
                return false;
            }

            var manifestBytes = File.ReadAllBytes(_manifestFilePath);
            var manifest = JsonSerializer.Deserialize<VaultIntegrityManifest>(manifestBytes, JsonOptions);
            if (manifest is null || string.IsNullOrWhiteSpace(manifest.HmacHex))
            {
                projects = [];
                error = "Guardrail integrity manifest is malformed.";
                return false;
            }

            var hmacKey = GetOrCreateHmacKey();

            // Support verified one-time upgrade from legacy v1 file-hash manifests (IndexSha256 / ProjectHashes).
            if (IsLegacyFileHashManifest(manifest))
            {
                if (!VerifyLegacyFileHashManifestLocked(hmacKey, manifest, out error))
                {
                    projects = [];
                    return false;
                }

                foreach (var ws in loaded)
                {
                    NormalizeLegacyWorkspacePostVerify(ws);
                }
                if (upgradeLegacyManifest)
                {
                    UpgradeAndSealVerifiedProjectsLocked(loaded);
                }
                projects = loaded;
                error = null;
                return true;
            }

            var normalizedDigests = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (manifest.ProjectDigests is not null)
            {
                foreach (var kvp in manifest.ProjectDigests)
                {
                    if (!string.IsNullOrWhiteSpace(kvp.Key) && !string.IsNullOrWhiteSpace(kvp.Value))
                    {
                        normalizedDigests[kvp.Key.Trim()] = kvp.Value.Trim().ToUpperInvariant();
                    }
                }
            }

            var expectedHmac = ComputeCanonicalManifestHmac(hmacKey, manifest.Version, manifest.IndexDigestHex, normalizedDigests);
            var actualHmac = Convert.FromHexString(manifest.HmacHex.Trim());
            if (actualHmac.Length != expectedHmac.Length ||
                !CryptographicOperations.FixedTimeEquals(actualHmac, expectedHmac))
            {
                projects = [];
                error = "Guardrail vault HMAC signature mismatch (tampering detected).";
                return false;
            }

            var expectedIndexHash = ComputeCanonicalIndexHashHex(index.WorkspaceIds);
            if (!string.Equals(expectedIndexHash, manifest.IndexDigestHex?.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                projects = [];
                error = "Guardrail workspace index digest mismatch (tampering detected).";
                return false;
            }

            if (normalizedDigests.Count != loaded.Count)
            {
                projects = [];
                error = "Guardrail project count mismatch against signed manifest.";
                return false;
            }

            foreach (var ws in loaded)
            {
                if (!normalizedDigests.TryGetValue(ws.Id, out var expectedDigest))
                {
                    projects = [];
                    error = $"Unrecognized guardrail project '{ws.Id}' not present in signed manifest.";
                    return false;
                }

                var actualDigest = manifest.Version switch
                {
                    >= CurrentManifestVersion => ComputeCanonicalWorkspaceHashHex(ws),
                    3 => ComputeCanonicalWorkspaceHashHexV3(ws),
                    _ => ComputeCanonicalWorkspaceHashHexV2(ws)
                };
                if (!string.Equals(actualDigest, expectedDigest, StringComparison.OrdinalIgnoreCase))
                {
                    projects = [];
                    error = $"Guardrail project '{ws.Id}' failed integrity hash verification.";
                    return false;
                }
            }

            if (manifest.Version < CurrentManifestVersion)
            {
                foreach (var ws in loaded)
                {
                    NormalizeLegacyWorkspacePostVerify(ws);
                }

                if (upgradeLegacyManifest)
                {
                    UpgradeAndSealVerifiedProjectsLocked(loaded);
                }
            }

            if (Directory.Exists(_projectsDirectory))
            {
                foreach (var file in Directory.EnumerateFiles(_projectsDirectory, "*.aegisx"))
                {
                    var key = Path.GetFileNameWithoutExtension(file);
                    if (!normalizedDigests.Keys.Any(id => string.Equals(SanitizeId(id), key, StringComparison.OrdinalIgnoreCase)))
                    {
                        projects = [];
                        error = $"Unrecognized guardrail file '{Path.GetFileName(file)}' found in vault.";
                        return false;
                    }
                }
            }

            projects = loaded;
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            projects = [];
            error = $"Guardrail integrity verification failed: {ex.Message}";
            return false;
        }
    }

    private List<ProjectWorkspace> LoadIndexedProjectsStrictLockedRaw(WorkspaceIndexRecord index)
    {
        var result = new List<ProjectWorkspace>(index.WorkspaceIds.Count);
        foreach (var id in index.WorkspaceIds)
        {
            var path = GetProjectFilePath(id);
            if (!File.Exists(path))
            {
                throw new CryptographicException($"Indexed guardrail project file for '{id}' is missing.");
            }

            var record = ReadEncryptedStrict<ProjectGuardrailRecord>(path, $"project:{id}")
                ?? throw new CryptographicException($"Guardrail project '{id}' failed decryption.");

            result.Add(MapToModelRaw(record));
        }

        return result;
    }

    private int ReadManifestVersionLocked()
    {
        if (!File.Exists(_manifestFilePath))
        {
            return 0;
        }

        var manifestBytes = File.ReadAllBytes(_manifestFilePath);
        var manifest = JsonSerializer.Deserialize<VaultIntegrityManifest>(manifestBytes, JsonOptions);
        return manifest?.Version ?? 0;
    }

    private void UpgradeAndSealVerifiedProjectsLocked(IReadOnlyList<ProjectWorkspace> normalizedProjects)
    {
        var canonicalList = normalizedProjects
            .Select(ws => CanonicalizeWorkspace(ws, includeOverrideBasicRules: true))
            .ToList();
        foreach (var canonical in canonicalList)
        {
            SaveProjectRecordInternal(canonical);
        }

        SealManifestLocked(canonicalList);
    }

    private void SealManifestLocked(IReadOnlyList<ProjectWorkspace> projects)
    {
        EnsureDirectories();
        var ids = projects.Select(p => p.Id).ToList();
        var digests = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ws in projects)
        {
            digests[ws.Id.Trim()] = ComputeCanonicalWorkspaceHashHex(ws).ToUpperInvariant();
        }

        var indexDigestHex = ComputeCanonicalIndexHashHex(ids).ToUpperInvariant();
        var hmacKey = GetOrCreateHmacKey();
        var manifest = new VaultIntegrityManifest
        {
            Version = CurrentManifestVersion,
            IndexDigestHex = indexDigestHex,
            ProjectDigests = digests,
            HmacHex = Convert.ToHexString(ComputeCanonicalManifestHmac(hmacKey, CurrentManifestVersion, indexDigestHex, digests))
        };

        byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);
        WriteAtomicFile(_manifestFilePath, manifestBytes);
    }

    private static bool IsLegacyFileHashManifest(VaultIntegrityManifest manifest) =>
        manifest.Version == 1 &&
        manifest.IndexDigestHex is null &&
        (manifest.IndexSha256 is not null || manifest.ProjectHashes is { Count: > 0 });

    private bool VerifyLegacyFileHashManifestLocked(
        byte[] hmacKey,
        VaultIntegrityManifest manifest,
        out string? error)
    {
        var sb = new StringBuilder()
            .Append("v=").Append(manifest.Version)
            .Append("|idx=").Append(manifest.IndexSha256 ?? string.Empty);

        var projectHashes = manifest.ProjectHashes ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in projectHashes.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append('|').Append(kvp.Key).Append('=').Append(kvp.Value);
        }

        var expectedTag = HMACSHA256.HashData(hmacKey, Utf8NoBom.GetBytes(sb.ToString()));
        var storedTag = Convert.FromHexString(manifest.HmacHex!.Trim());
        if (storedTag.Length != expectedTag.Length ||
            !CryptographicOperations.FixedTimeEquals(storedTag, expectedTag))
        {
            error = "Guardrail vault HMAC signature mismatch (tampering detected).";
            return false;
        }

        if (manifest.IndexSha256 is not null)
        {
            using var idxStream = File.OpenRead(_indexFilePath);
            var actualIdxHash = Convert.ToHexString(SHA256.HashData(idxStream));
            if (!string.Equals(actualIdxHash, manifest.IndexSha256, StringComparison.OrdinalIgnoreCase))
            {
                error = "Guardrail workspace index file hash mismatch (tampering detected).";
                return false;
            }
        }

        foreach (var (wsId, expectedFileHash) in projectHashes)
        {
            var projectPath = GetProjectFilePath(wsId);
            if (!File.Exists(projectPath))
            {
                error = $"Guardrail project file for '{wsId}' is missing.";
                return false;
            }

            using var projStream = File.OpenRead(projectPath);
            var actualFileHash = Convert.ToHexString(SHA256.HashData(projStream));
            if (!string.Equals(actualFileHash, expectedFileHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Guardrail project '{wsId}' failed integrity hash verification.";
                return false;
            }
        }

        if (Directory.Exists(_projectsDirectory))
        {
            foreach (var file in Directory.EnumerateFiles(_projectsDirectory, "*.aegisx"))
            {
                var key = Path.GetFileNameWithoutExtension(file);
                if (!projectHashes.Keys.Any(id => string.Equals(SanitizeId(id), key, StringComparison.OrdinalIgnoreCase)))
                {
                    error = $"Unrecognized guardrail file '{Path.GetFileName(file)}' found in vault.";
                    return false;
                }
            }
        }

        error = null;
        return true;
    }

    private static string ComputeCanonicalIndexHashHex(IEnumerable<string> workspaceIds)
    {
        var ordered = workspaceIds
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(id => id, StringComparer.OrdinalIgnoreCase)
            .ThenBy(id => id, StringComparer.Ordinal)
            .ToArray();

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(ordered, CanonicalJsonOptions);
        return Convert.ToHexString(SHA256.HashData(utf8));
    }

    private static string ComputeCanonicalWorkspaceHashHex(ProjectWorkspace workspace)
    {
        var canonical = CanonicalizeWorkspace(workspace, includeOverrideBasicRules: true);
        var payload = new
        {
            id = canonical.Id,
            name = canonical.Name,
            path = canonical.Path,
            futureAccessToken = canonical.FutureAccessToken ?? string.Empty,
            isGuardAttached = canonical.IsGuardAttached,
            guardEnabled = canonical.GuardEnabled,
            basicRules = canonical.BasicRules
                .OrderBy(p => p.Tool, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.Tool, StringComparer.Ordinal)
                .Select(p => new
                {
                    tool = p.Tool.Trim(),
                    scope = p.Scope.Trim(),
                    decision = p.Decision.ToString()
                })
                .ToArray(),
            agents = canonical.Agents
                .OrderBy(a => a.Id, StringComparer.OrdinalIgnoreCase)
                .ThenBy(a => a.Id, StringComparer.Ordinal)
                .Select(a => new CanonicalAgentV3
                {
                    Id = a.Id,
                    Name = a.Name,
                    ShortName = a.ShortName,
                    GuardAttached = a.GuardAttached,
                    OverrideBasicRules = a.OverrideBasicRules,
                    Permissions = a.Permissions
                        .OrderBy(p => p.Tool, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p.Tool, StringComparer.Ordinal)
                        .ThenBy(p => p.Scope, StringComparer.Ordinal)
                        .ThenBy(p => p.Decision.ToString(), StringComparer.Ordinal)
                        .Select(p => new CanonicalPermissionV3
                        {
                            Tool = p.Tool.Trim(),
                            Scope = p.Scope.Trim(),
                            Decision = p.Decision.ToString(),
                            IsCustomized = p.IsCustomized
                        })
                        .ToArray(),
                    PathJailPatterns = a.PathJailPatterns
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim().Replace('/', '\\'))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p, StringComparer.Ordinal)
                        .ToArray(),
                    ShellRegexPatterns = a.ShellRegexPatterns
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim())
                        .Distinct(StringComparer.Ordinal)
                        .OrderBy(p => p, StringComparer.Ordinal)
                        .ToArray()
                })
                .ToArray()
        };

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(payload, CanonicalJsonOptions);
        return Convert.ToHexString(SHA256.HashData(utf8));
    }

    private static string ComputeCanonicalWorkspaceHashHexV3(ProjectWorkspace workspace)
    {
        var canonical = CanonicalizeWorkspace(workspace, includeOverrideBasicRules: false);
        var payload = new
        {
            id = canonical.Id,
            name = canonical.Name,
            path = canonical.Path,
            futureAccessToken = canonical.FutureAccessToken ?? string.Empty,
            isGuardAttached = canonical.IsGuardAttached,
            guardEnabled = canonical.GuardEnabled,
            basicRules = canonical.BasicRules
                .OrderBy(p => p.Tool, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.Tool, StringComparer.Ordinal)
                .Select(p => new
                {
                    tool = p.Tool.Trim(),
                    scope = p.Scope.Trim(),
                    decision = p.Decision.ToString()
                })
                .ToArray(),
            agents = canonical.Agents
                .OrderBy(a => a.Id, StringComparer.OrdinalIgnoreCase)
                .ThenBy(a => a.Id, StringComparer.Ordinal)
                .Select(a => new
                {
                    id = a.Id,
                    name = a.Name,
                    shortName = a.ShortName,
                    guardAttached = a.GuardAttached,
                    permissions = a.Permissions
                        .OrderBy(p => p.Tool, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p.Tool, StringComparer.Ordinal)
                        .ThenBy(p => p.Scope, StringComparer.Ordinal)
                        .ThenBy(p => p.Decision.ToString(), StringComparer.Ordinal)
                        .Select(p => new
                        {
                            tool = p.Tool.Trim(),
                            scope = p.Scope.Trim(),
                            decision = p.Decision.ToString(),
                            isCustomized = p.IsCustomized
                        })
                        .ToArray(),
                    pathJailPatterns = a.PathJailPatterns
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim().Replace('/', '\\'))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p, StringComparer.Ordinal)
                        .ToArray(),
                    shellRegexPatterns = a.ShellRegexPatterns
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim())
                        .Distinct(StringComparer.Ordinal)
                        .OrderBy(p => p, StringComparer.Ordinal)
                        .ToArray()
                })
                .ToArray()
        };

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(payload, CanonicalJsonOptions);
        return Convert.ToHexString(SHA256.HashData(utf8));
    }

    private static string ComputeCanonicalWorkspaceHashHexV2(ProjectWorkspace workspace)
    {
        var canonical = CanonicalizeWorkspace(workspace, includeOverrideBasicRules: false);
        var payload = new
        {
            id = canonical.Id,
            name = canonical.Name,
            path = canonical.Path,
            futureAccessToken = canonical.FutureAccessToken ?? string.Empty,
            guardEnabled = canonical.GuardEnabled,
            agents = canonical.Agents
                .OrderBy(a => a.Id, StringComparer.OrdinalIgnoreCase)
                .ThenBy(a => a.Id, StringComparer.Ordinal)
                .Select(a => new
                {
                    id = a.Id,
                    name = a.Name,
                    shortName = a.ShortName,
                    guardAttached = a.GuardAttached,
                    permissions = a.Permissions
                        .OrderBy(p => p.Tool, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p.Tool, StringComparer.Ordinal)
                        .ThenBy(p => p.Scope, StringComparer.Ordinal)
                        .ThenBy(p => p.Decision.ToString(), StringComparer.Ordinal)
                        .Select(p => new
                        {
                            tool = p.Tool.Trim(),
                            scope = p.Scope.Trim(),
                            decision = p.Decision.ToString()
                        })
                        .ToArray(),
                    pathJailPatterns = a.PathJailPatterns
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim().Replace('/', '\\'))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p, StringComparer.Ordinal)
                        .ToArray(),
                    shellRegexPatterns = a.ShellRegexPatterns
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p.Trim())
                        .Distinct(StringComparer.Ordinal)
                        .OrderBy(p => p, StringComparer.Ordinal)
                        .ToArray()
                })
                .ToArray()
        };

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(payload, CanonicalJsonOptions);
        return Convert.ToHexString(SHA256.HashData(utf8));
    }

    private static byte[] ComputeCanonicalManifestHmac(
        byte[] key,
        int version,
        string? indexDigestHex,
        IReadOnlyDictionary<string, string> projectDigests)
    {
        var sb = new StringBuilder()
            .Append("v=").Append(version)
            .Append("|idx=").Append((indexDigestHex ?? string.Empty).Trim().ToUpperInvariant());

        foreach (var kvp in projectDigests
            .OrderBy(k => k.Key.Trim(), StringComparer.OrdinalIgnoreCase)
            .ThenBy(k => k.Key.Trim(), StringComparer.Ordinal))
        {
            sb.Append('|')
              .Append(kvp.Key.Trim())
              .Append('=')
              .Append(kvp.Value.Trim().ToUpperInvariant());
        }

        return HMACSHA256.HashData(key, Utf8NoBom.GetBytes(sb.ToString()));
    }

    private static ProjectWorkspace CanonicalizeWorkspace(ProjectWorkspace source, bool includeOverrideBasicRules)
    {
        var canonicalPath = NormalizeCanonicalWorkspacePath(source.Path);
        var ws = new ProjectWorkspace
        {
            Id = source.Id.Trim(),
            Name = source.Name.Trim(),
            Path = canonicalPath,
            FutureAccessToken = source.FutureAccessToken,
            IsGuardAttached = source.IsGuardAttached
        };

        foreach (var basic in ToolActionMapper.NormalizeBasicRules(source.BasicRules))
        {
            ws.BasicRules.Add(basic);
        }

        foreach (var a in source.Agents)
        {
            var agent = new AgentConfig
            {
                Id = a.Id.Trim(),
                Name = a.Name.Trim(),
                ShortName = a.ShortName.Trim(),
                ProjectId = ws.Id,
                ProjectName = ws.Name,
                WorkspacePath = canonicalPath,
                GuardAttached = a.GuardAttached,
                Connected = a.Connected,
                OverrideBasicRules = includeOverrideBasicRules && a.OverrideBasicRules
            };

            foreach (var p in a.Permissions)
            {
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = p.Tool.Trim(),
                    Scope = string.IsNullOrWhiteSpace(p.Scope) ? "Custom tool guardrail" : p.Scope.Trim(),
                    Decision = p.Decision,
                    IsCustomized = p.IsCustomized
                });
            }

            foreach (var pat in a.PathJailPatterns)
            {
                if (!string.IsNullOrWhiteSpace(pat))
                {
                    agent.PathJailPatterns.Add(pat.Trim().Replace('/', '\\'));
                }
            }

            foreach (var rx in a.ShellRegexPatterns)
            {
                if (!string.IsNullOrWhiteSpace(rx))
                {
                    agent.ShellRegexPatterns.Add(rx.Trim());
                }
            }

            ws.Agents.Add(agent);
        }

        return ws;
    }

    private static string NormalizeCanonicalWorkspacePath(string rawPath)
    {
        var trimmed = (rawPath ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return string.Empty;
        }

        try
        {
            var full = Path.GetFullPath(trimmed.Replace('/', '\\'));
            return full.Length > 3 ? full.TrimEnd('\\') : full;
        }
        catch
        {
            return trimmed.Replace('/', '\\').TrimEnd('\\');
        }
    }

    private void SaveProjectRecordInternal(ProjectWorkspace workspace)
    {
        var record = MapToRecord(workspace);
        var path = GetProjectFilePath(workspace.Id);
        WriteEncrypted(path, record, $"project:{workspace.Id}");
    }

    private void WriteIndexInternal(List<string> workspaceIds)
    {
        var index = new WorkspaceIndexRecord { WorkspaceIds = workspaceIds };
        WriteEncrypted(_indexFilePath, index, "index");
    }

    private void EnsureDirectories()
    {
        Directory.CreateDirectory(_baseDirectory);
        Directory.CreateDirectory(_projectsDirectory);
        TryHardenAttributes(_baseDirectory, isDirectory: true);
        TryHardenAttributes(_projectsDirectory, isDirectory: true);
    }

    private string GetProjectFilePath(string workspaceId) =>
        Path.Combine(_projectsDirectory, $"{SanitizeId(workspaceId)}.aegisx");

    private static string SanitizeId(string workspaceId)
    {
        var safeChars = workspaceId
            .Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '_')
            .ToArray();
        var safeId = new string(safeChars);
        if (string.IsNullOrWhiteSpace(safeId))
            safeId = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(workspaceId)));
        return safeId;
    }

    private byte[] GetOrCreateMasterKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_cachedMasterKey is not null)
            return _cachedMasterKey;

        EnsureDirectories();

        if (File.Exists(_masterKeyFilePath))
        {
            byte[] wrapped = File.ReadAllBytes(_masterKeyFilePath);
            byte[] unwrapped = UnprotectKeyForCurrentUser(wrapped, DpapiEntropy);
            if (unwrapped.Length == 32)
            {
                _cachedMasterKey = unwrapped;
                return _cachedMasterKey;
            }
            CryptographicOperations.ZeroMemory(unwrapped);
            throw new CryptographicException("Invalid DPAPI master key length.");
        }

        byte[] newMasterKey = RandomNumberGenerator.GetBytes(32);
        byte[] protectedKey = ProtectKeyForCurrentUser(newMasterKey, DpapiEntropy);
        WriteAtomicFile(_masterKeyFilePath, protectedKey);
        _cachedMasterKey = newMasterKey;
        return _cachedMasterKey;
    }

    private byte[] GetOrCreateHmacKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_cachedHmacKey is not null)
            return _cachedHmacKey;

        EnsureDirectories();

        if (File.Exists(_hmacKeyFilePath))
        {
            byte[] wrapped = File.ReadAllBytes(_hmacKeyFilePath);
            byte[] unwrapped = UnprotectKeyForCurrentUser(wrapped, HmacDpapiEntropy);
            if (unwrapped.Length == 32)
            {
                _cachedHmacKey = unwrapped;
                return _cachedHmacKey;
            }
            CryptographicOperations.ZeroMemory(unwrapped);
            throw new CryptographicException("Invalid DPAPI HMAC key length.");
        }

        byte[] newKey = RandomNumberGenerator.GetBytes(32);
        byte[] protectedKey = ProtectKeyForCurrentUser(newKey, HmacDpapiEntropy);
        WriteAtomicFile(_hmacKeyFilePath, protectedKey);
        _cachedHmacKey = newKey;
        return _cachedHmacKey;
    }

    private void WriteEncrypted<T>(string filePath, T payload, string aadContext)
    {
        byte[] masterKey = GetOrCreateMasterKey();
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] subKey = new byte[32];
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        byte[] aad = Encoding.UTF8.GetBytes(aadContext);
        byte[] info = Encoding.UTF8.GetBytes($"aegisx:v2:{aadContext}");

        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, subKey, salt, info);

            using (var aes = new AesGcm(subKey, 16))
            {
                aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            }

            using var ms = new MemoryStream(MagicV2.Length + 1 + 16 + 12 + 16 + 4 + ciphertext.Length);
            using (var writer = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
            {
                writer.Write(MagicV2);
                writer.Write((byte)2);
                writer.Write(salt);
                writer.Write(nonce);
                writer.Write(tag);
                writer.Write(ciphertext.Length);
                writer.Write(ciphertext);
            }

            WriteAtomicFile(filePath, ms.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(subKey);
        }
    }

    private T? ReadEncryptedStrict<T>(string filePath, string aadContext) where T : class
    {
        byte[] raw = File.ReadAllBytes(filePath);
        if (raw.Length < 6)
            throw new CryptographicException($"Corrupted guardrail file '{Path.GetFileName(filePath)}'.");

        using var ms = new MemoryStream(raw);
        using var reader = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);

        byte[] magic = reader.ReadBytes(5);
        if (magic.AsSpan().SequenceEqual(MagicV2))
            return ReadV2Payload<T>(reader, aadContext);

        if (magic.AsSpan().SequenceEqual(MagicV1))
            return ReadV1Payload<T>(reader, aadContext);

        throw new CryptographicException($"Unknown guardrail file magic header in '{Path.GetFileName(filePath)}'.");
    }

    private T? ReadV2Payload<T>(BinaryReader reader, string aadContext) where T : class
    {
        byte version = reader.ReadByte();
        if (version != 2)
            throw new CryptographicException($"Unsupported V2 version {version}.");

        byte[] salt = reader.ReadBytes(16);
        byte[] nonce = reader.ReadBytes(12);
        byte[] tag = reader.ReadBytes(16);
        int cipherLen = reader.ReadInt32();
        if (cipherLen < 0 || cipherLen > 16 * 1024 * 1024)
            throw new CryptographicException($"Invalid ciphertext length {cipherLen}.");

        byte[] ciphertext = reader.ReadBytes(cipherLen);
        if (ciphertext.Length != cipherLen)
            throw new CryptographicException("Truncated encrypted payload.");

        byte[] masterKey = GetOrCreateMasterKey();
        byte[] subKey = new byte[32];
        byte[] plaintext = new byte[cipherLen];
        byte[] aad = Encoding.UTF8.GetBytes(aadContext);
        byte[] info = Encoding.UTF8.GetBytes($"aegisx:v2:{aadContext}");

        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, subKey, salt, info);
            using var aes = new AesGcm(subKey, 16);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return JsonSerializer.Deserialize<T>(plaintext, JsonOptions);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static T? ReadV1Payload<T>(BinaryReader reader, string aadContext) where T : class
    {
        byte version = reader.ReadByte();
        if (version != 1)
            throw new CryptographicException($"Unsupported V1 version {version}.");

        int wrappedLen = reader.ReadInt32();
        if (wrappedLen <= 0 || wrappedLen > 65536)
            throw new CryptographicException($"Invalid wrapped key length {wrappedLen}.");

        byte[] wrappedDek = reader.ReadBytes(wrappedLen);
        byte[] nonce = reader.ReadBytes(12);
        byte[] tag = reader.ReadBytes(16);
        int cipherLen = reader.ReadInt32();
        if (cipherLen < 0 || cipherLen > 16 * 1024 * 1024)
            throw new CryptographicException($"Invalid ciphertext length {cipherLen}.");

        byte[] ciphertext = reader.ReadBytes(cipherLen);
        byte[] dek = UnprotectKeyForCurrentUser(wrappedDek, DpapiEntropy);
        byte[] plaintext = new byte[cipherLen];
        byte[] aad = Encoding.UTF8.GetBytes(aadContext);

        try
        {
            using var aes = new AesGcm(dek, 16);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return JsonSerializer.Deserialize<T>(plaintext, JsonOptions);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void WriteAtomicFile(string filePath, byte[] bytes)
    {
        string tempPath = $"{filePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(tempPath, bytes);
            File.Move(tempPath, filePath, overwrite: true);
            TryHardenAttributes(filePath, isDirectory: false);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                    File.Delete(tempPath);
            }
            catch
            {
            }

            throw;
        }
    }

    private static void TryHardenAttributes(string path, bool isDirectory)
    {
        try
        {
            var current = File.GetAttributes(path);
            var desired = current | FileAttributes.Hidden | FileAttributes.NotContentIndexed;
            if (isDirectory)
                desired |= FileAttributes.Directory;
            File.SetAttributes(path, desired);
        }
        catch
        {
        }
    }

    private static string GetPortableLocalAppDataDirectory()
    {
        var path = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(path))
            return path;

        return Environment.ExpandEnvironmentVariables("%LOCALAPPDATA%");
    }

    private static byte[] ProtectKeyForCurrentUser(byte[] keyBytes, byte[] entropy) =>
        OperatingSystem.IsWindows() ? DpapiProtect(keyBytes, entropy) : keyBytes.ToArray();

    private static byte[] UnprotectKeyForCurrentUser(byte[] wrappedBytes, byte[] entropy) =>
        OperatingSystem.IsWindows() ? DpapiUnprotect(wrappedBytes, entropy) : wrappedBytes.ToArray();

    private static ProjectGuardrailRecord MapToRecord(ProjectWorkspace ws) => new()
    {
        Id = ws.Id,
        Name = ws.Name,
        Path = ws.Path,
        FutureAccessToken = ws.FutureAccessToken,
        IsGuardAttached = ws.IsGuardAttached,
        GuardEnabled = ws.IsGuardAttached,
        BasicRules = ToolActionMapper.NormalizeBasicRules(ws.BasicRules)
            .Select(p => new ToolPermissionRecord
            {
                Tool = p.Tool,
                Scope = p.Scope,
                Decision = p.Decision,
                IsCustomized = false
            }).ToList(),
        UpdatedUtc = DateTimeOffset.UtcNow,
        Agents = ws.Agents.Select(a => new AgentGuardrailRecord
        {
            Id = a.Id,
            Name = a.Name,
            ShortName = a.ShortName,
            ProjectId = ws.Id,
            ProjectName = ws.Name,
            WorkspacePath = ws.Path,
            GuardAttached = a.GuardAttached,
            Connected = a.Connected,
            OverrideBasicRules = a.OverrideBasicRules ? true : null,
            Permissions = a.Permissions.Select(p => new ToolPermissionRecord
            {
                Tool = p.Tool,
                Scope = p.Scope,
                Decision = p.Decision,
                IsCustomized = p.IsCustomized
            }).ToList(),
            PathJailPatterns = [.. a.PathJailPatterns],
            ShellRegexPatterns = [.. a.ShellRegexPatterns]
        }).ToList()
    };

    private static ProjectWorkspace MapToModelRaw(ProjectGuardrailRecord record)
    {
        var ws = new ProjectWorkspace
        {
            Id = record.Id,
            Name = record.Name,
            Path = record.Path,
            FutureAccessToken = record.FutureAccessToken,
            IsGuardAttached = record.IsGuardAttached ?? record.GuardEnabled
        };

        var loadedBasic = record.BasicRules?.Select(p => new ToolPermission
        {
            Tool = p.Tool,
            Scope = p.Scope,
            Decision = p.Decision,
            IsCustomized = false
        });
        foreach (var basic in ToolActionMapper.NormalizeBasicRules(loadedBasic))
        {
            ws.BasicRules.Add(basic);
        }

        foreach (var a in record.Agents)
        {
            var agent = new AgentConfig
            {
                Id = a.Id,
                Name = a.Name,
                ShortName = a.ShortName,
                ProjectId = record.Id,
                ProjectName = record.Name,
                WorkspacePath = record.Path,
                GuardAttached = a.GuardAttached,
                Connected = a.Connected,
                OverrideBasicRules = a.OverrideBasicRules ?? false
            };

            foreach (var p in a.Permissions)
            {
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = p.Tool,
                    Scope = p.Scope,
                    Decision = p.Decision,
                    IsCustomized = p.IsCustomized
                });
            }

            foreach (var pathPattern in a.PathJailPatterns)
                agent.PathJailPatterns.Add(pathPattern);

            foreach (var regexPattern in a.ShellRegexPatterns)
                agent.ShellRegexPatterns.Add(regexPattern);

            ws.Agents.Add(agent);
        }

        return ws;
    }

    private static void NormalizeLegacyWorkspacePostVerify(ProjectWorkspace ws)
    {
        var normalizedBasic = ToolActionMapper.NormalizeBasicRules(ws.BasicRules);
        ws.BasicRules.Clear();
        foreach (var b in normalizedBasic)
        {
            ws.BasicRules.Add(b);
        }

        var basicDecisionByTool = normalizedBasic.ToDictionary(
            b => b.Tool,
            b => b.Decision,
            StringComparer.OrdinalIgnoreCase);

        foreach (var agent in ws.Agents)
        {
            bool hasCustomBasic = agent.Permissions.Any(
                p => ToolActionMapper.IsBasicRuleTool(p.Tool) && p.IsCustomized);
            agent.OverrideBasicRules = agent.OverrideBasicRules || hasCustomBasic;

            var customBasicByTool = new Dictionary<string, PolicyRuleDecision>(StringComparer.OrdinalIgnoreCase);
            if (agent.OverrideBasicRules)
            {
                foreach (var p in agent.Permissions.Where(p => ToolActionMapper.IsBasicRuleTool(p.Tool)))
                {
                    customBasicByTool[ToolActionMapper.NormalizeTool(p.Tool)] = ToolActionMapper.NormalizeBinaryDecision(p.Decision);
                }
            }

            var normalizedCommands = ToolActionMapper.NormalizeAgentCommandRules(agent.Permissions);
            agent.Permissions.Clear();

            foreach (var basicTool in ToolActionMapper.BasicRuleTools)
            {
                bool isOverride = agent.OverrideBasicRules && customBasicByTool.ContainsKey(basicTool);
                var decision = isOverride
                    ? customBasicByTool[basicTool]
                    : (basicDecisionByTool.TryGetValue(basicTool, out var dec) ? dec : PolicyRuleDecision.Allow);
                agent.Permissions.Add(new ToolPermission
                {
                    Tool = basicTool,
                    Scope = ToolActionMapper.GetBasicRuleScope(basicTool),
                    Decision = decision,
                    IsCustomized = isOverride
                });
            }

            foreach (var cmd in normalizedCommands)
            {
                agent.Permissions.Add(cmd);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    private const uint CryptprotectUiForbidden = 0x1;

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[] DpapiProtect(byte[] plainBytes, byte[] entropyBytes)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB entropyBlob = default;
        DATA_BLOB outBlob = default;

        try
        {
            inBlob = AllocBlob(plainBytes);
            entropyBlob = AllocBlob(entropyBytes);

            if (!CryptProtectData(ref inBlob, "AegisX Guardrail Master Key", ref entropyBlob, IntPtr.Zero, IntPtr.Zero, CryptprotectUiForbidden, out outBlob))
                throw new CryptographicException($"CryptProtectData failed with error {Marshal.GetLastWin32Error()}.");

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
            return output;
        }
        finally
        {
            FreeInputBlob(inBlob);
            FreeInputBlob(entropyBlob);
            if (outBlob.pbData != IntPtr.Zero)
                LocalFree(outBlob.pbData);
        }
    }

    private static byte[] DpapiUnprotect(byte[] protectedBytes, byte[] entropyBytes)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB entropyBlob = default;
        DATA_BLOB outBlob = default;

        try
        {
            inBlob = AllocBlob(protectedBytes);
            entropyBlob = AllocBlob(entropyBytes);

            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entropyBlob, IntPtr.Zero, IntPtr.Zero, CryptprotectUiForbidden, out outBlob))
                throw new CryptographicException($"CryptUnprotectData failed with error {Marshal.GetLastWin32Error()}.");

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
            return output;
        }
        finally
        {
            FreeInputBlob(inBlob);
            FreeInputBlob(entropyBlob);
            if (outBlob.pbData != IntPtr.Zero)
                LocalFree(outBlob.pbData);
        }
    }

    private static DATA_BLOB AllocBlob(byte[] data)
    {
        if (data.Length == 0)
            return new DATA_BLOB { cbData = 0, pbData = IntPtr.Zero };

        IntPtr ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data, 0, ptr, data.Length);
        return new DATA_BLOB { cbData = data.Length, pbData = ptr };
    }

    private static void FreeInputBlob(DATA_BLOB blob)
    {
        if (blob.pbData != IntPtr.Zero)
            Marshal.FreeHGlobal(blob.pbData);
    }

    private sealed class WorkspaceIndexRecord
    {
        public List<string> WorkspaceIds { get; set; } = [];
    }

    private sealed class VaultIntegrityManifest
    {
        public int Version { get; set; } = CurrentManifestVersion;
        public string? IndexDigestHex { get; set; }
        public Dictionary<string, string>? ProjectDigests { get; set; }
        public string? IndexSha256 { get; set; }
        public Dictionary<string, string>? ProjectHashes { get; set; }
        public string? HmacHex { get; set; }
    }

    private sealed class ProjectGuardrailRecord
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Path { get; set; } = string.Empty;
        public string? FutureAccessToken { get; set; }
        public bool? IsGuardAttached { get; set; }
        public bool GuardEnabled { get; set; }
        public List<ToolPermissionRecord> BasicRules { get; set; } = [];
        public DateTimeOffset UpdatedUtc { get; set; }
        public List<AgentGuardrailRecord> Agents { get; set; } = [];
    }

    private sealed class AgentGuardrailRecord
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string ShortName { get; set; } = string.Empty;
        public string ProjectId { get; set; } = string.Empty;
        public string ProjectName { get; set; } = string.Empty;
        public string WorkspacePath { get; set; } = string.Empty;
        public bool GuardAttached { get; set; }
        public bool Connected { get; set; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public bool? OverrideBasicRules { get; set; }
        public List<ToolPermissionRecord> Permissions { get; set; } = [];
        public List<string> PathJailPatterns { get; set; } = [];
        public List<string> ShellRegexPatterns { get; set; } = [];
    }

    private sealed class CanonicalAgentV3
    {
        public string Id { get; init; } = string.Empty;
        public string Name { get; init; } = string.Empty;
        public string ShortName { get; init; } = string.Empty;
        public bool GuardAttached { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool OverrideBasicRules { get; init; }
        public CanonicalPermissionV3[] Permissions { get; init; } = [];
        public string[] PathJailPatterns { get; init; } = [];
        public string[] ShellRegexPatterns { get; init; } = [];
    }

    private sealed class CanonicalPermissionV3
    {
        public string Tool { get; init; } = string.Empty;
        public string Scope { get; init; } = string.Empty;
        public string Decision { get; init; } = string.Empty;
        public bool IsCustomized { get; init; }
    }

    private sealed class ToolPermissionRecord
    {
        public string Tool { get; set; } = string.Empty;
        public string Scope { get; set; } = string.Empty;
        public PolicyRuleDecision Decision { get; set; }
        public bool IsCustomized { get; set; }
    }
}
