using System.Security.Cryptography;
using AegisX.Daemon.Configuration;
using AegisX.Daemon.Contracts;
using AegisX.Models;
using AegisX.Services;
using Microsoft.Extensions.Options;

namespace AegisX.Daemon.Data;

/// <summary>
/// Thread-safe backend adapter around <see cref="SecureGuardrailStore"/> adding
/// DPAPI-sealed canonical HMAC-SHA256 verification with automatic Deny-All fallback on tampering.
/// </summary>
public sealed class WorkspaceGuardrailStore : IWorkspaceGuardrailStore, IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly SecureGuardrailStore _inner;

    private bool _isTamperedDenyAll;
    private string? _integrityError;

    public WorkspaceGuardrailStore(IOptions<AegisOptions> options)
        : this((options ?? throw new ArgumentNullException(nameof(options))).Value.Storage.GetExpandedVaultDirectory())
    {
    }

    public WorkspaceGuardrailStore(string vaultDirectory)
    {
        if (string.IsNullOrWhiteSpace(vaultDirectory))
        {
            throw new ArgumentException("Vault directory must not be empty.", nameof(vaultDirectory));
        }

        var expanded = AegisOptions.ExpandPortablePath(vaultDirectory);
        _inner = new SecureGuardrailStore(expanded);
    }

    public string StorageDirectory => _inner.StorageDirectory;
    public bool IsTamperedDenyAll => Volatile.Read(ref _isTamperedDenyAll);
    public string? IntegrityError => Volatile.Read(ref _integrityError);

    public void WarmUp()
    {
        _gate.Wait();
        try
        {
            _inner.WarmUp();
            VerifyIntegrityInternal(out _);
        }
        finally
        {
            _gate.Release();
        }
    }

    public bool VerifyIntegrity(out string? error)
    {
        _gate.Wait();
        try
        {
            return VerifyIntegrityInternal(out error);
        }
        finally
        {
            _gate.Release();
        }
    }

    public IReadOnlyList<ProjectWorkspace> LoadAllWorkspaces()
    {
        _gate.Wait();
        try
        {
            return LoadVerifiedWorkspacesLocked();
        }
        finally
        {
            _gate.Release();
        }
    }

    public ProjectWorkspace? GetWorkspace(string workspaceId)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
        {
            return null;
        }

        _gate.Wait();
        try
        {
            var workspaces = LoadVerifiedWorkspacesLocked();
            return workspaces.FirstOrDefault(
                w => string.Equals(w.Id, workspaceId, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            _gate.Release();
        }
    }

    public (ProjectWorkspace Workspace, AgentConfig Agent)? FindAgent(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return null;
        }

        _gate.Wait();
        try
        {
            var workspaces = LoadVerifiedWorkspacesLocked();

            foreach (var ws in workspaces)
            {
                var exact = ws.Agents.FirstOrDefault(a => string.Equals(a.Id, agentId, StringComparison.Ordinal));
                if (exact is not null)
                {
                    return (ws, exact);
                }
            }

            foreach (var ws in workspaces)
            {
                var ci = ws.Agents.FirstOrDefault(a => string.Equals(a.Id, agentId, StringComparison.OrdinalIgnoreCase));
                if (ci is not null)
                {
                    return (ws, ci);
                }
            }

            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void SaveWorkspace(ProjectWorkspace workspace)
    {
        ArgumentNullException.ThrowIfNull(workspace);

        _gate.Wait();
        try
        {
            string? verifyError = null;
            if (_isTamperedDenyAll || !VerifyIntegrityInternal(out verifyError))
            {
                throw new CryptographicException(_integrityError ?? verifyError ?? "Guardrail vault is in Deny-All tamper lockdown.");
            }

            try
            {
                _inner.SaveProject(workspace);
            }
            catch (CryptographicException ex)
            {
                TripTamper(ex.Message, out _);
                throw;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void DeleteWorkspace(string workspaceId)
    {
        if (string.IsNullOrWhiteSpace(workspaceId))
        {
            return;
        }

        _gate.Wait();
        try
        {
            string? verifyError = null;
            if (_isTamperedDenyAll || !VerifyIntegrityInternal(out verifyError))
            {
                throw new CryptographicException(_integrityError ?? verifyError ?? "Guardrail vault is in Deny-All tamper lockdown.");
            }

            try
            {
                _inner.DeleteProject(workspaceId);
            }
            catch (CryptographicException ex)
            {
                TripTamper(ex.Message, out _);
                throw;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _gate.Wait();
        try
        {
            _inner.Dispose();
        }
        finally
        {
            _gate.Release();
            _gate.Dispose();
        }
    }

    private IReadOnlyList<ProjectWorkspace> LoadVerifiedWorkspacesLocked()
    {
        if (_isTamperedDenyAll)
        {
            return [];
        }

        if (!_inner.TryLoadAllProjectsVerified(out var projects, out var error))
        {
            TripTamper(error ?? "Guardrail integrity verification failed.", out _);
            return [];
        }

        return projects;
    }

    private bool VerifyIntegrityInternal(out string? error)
    {
        if (_isTamperedDenyAll)
        {
            error = _integrityError;
            return false;
        }

        if (!_inner.VerifyIntegrity(out var innerError))
        {
            return TripTamper(innerError ?? "Guardrail integrity verification failed.", out error);
        }

        error = null;
        return true;
    }

    private bool TripTamper(string reason, out string? error)
    {
        Volatile.Write(ref _integrityError, reason);
        Volatile.Write(ref _isTamperedDenyAll, true);
        error = reason;
        return false;
    }
}
