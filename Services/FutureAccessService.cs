using System;
using System.Threading.Tasks;
using Windows.Storage;
using Windows.Storage.AccessCache;

namespace AegisX.Services;

/// <summary>
/// Persists and restores OS folder access credentials across app builds/runs via
/// Windows StorageApplicationPermissions.FutureAccessList when available, with safe
/// fallback for unpackaged WinUI 3 runs.
/// </summary>
public static class FutureAccessService
{
    public static async Task<string?> RegisterFolderAccessAsync(string workspaceId, string folderPath)
    {
        if (string.IsNullOrWhiteSpace(workspaceId) || string.IsNullOrWhiteSpace(folderPath))
            return null;

        try
        {
            StorageFolder folder = await StorageFolder.GetFolderFromPathAsync(folderPath);
            string token = BuildToken(workspaceId);
            StorageApplicationPermissions.FutureAccessList.AddOrReplace(token, folder);
            return token;
        }
        catch
        {
            // Unpackaged desktop builds without package identity may throw here;
            // encrypted workspace path persistence in SecureGuardrailStore still preserves access.
            return null;
        }
    }

    public static async Task<string?> ResolveFolderPathAsync(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return null;

        try
        {
            if (!StorageApplicationPermissions.FutureAccessList.ContainsItem(token))
                return null;

            StorageFolder folder = await StorageApplicationPermissions.FutureAccessList.GetFolderAsync(token);
            return folder.Path;
        }
        catch
        {
            return null;
        }
    }

    public static void RemoveFolderAccess(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return;

        try
        {
            if (StorageApplicationPermissions.FutureAccessList.ContainsItem(token))
            {
                StorageApplicationPermissions.FutureAccessList.Remove(token);
            }
        }
        catch
        {
            // Ignore when running unpackaged without package identity
        }
    }

    private static string BuildToken(string workspaceId)
    {
        string raw = $"aegisx-{workspaceId}";
        return raw.Length <= 64 ? raw : raw[..64];
    }
}
