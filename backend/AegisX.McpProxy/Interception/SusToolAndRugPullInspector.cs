using System.Buffers;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AegisX.McpProxy.Interception;

public enum CallSafetyVerdict
{
    Clean,
    FlaggedVerifyWithDaemon,
    ForceBlockImmediate
}

public sealed record CallSafetyFinding(
    CallSafetyVerdict Verdict,
    string? Category,
    string? Reason);

public sealed record ToolsListInspectionResult(
    bool IsBlocked,
    bool IsRugPullDetected,
    string? BlockReason,
    IReadOnlyList<string> FlaggedTools);

/// <summary>
/// Inspects downstream <c>tools/list</c> responses for mid-session schema/description mutations ("rug-pulls")
/// and prompt-injection directives, and screens <c>tools/call</c> + <c>resources/read</c> payloads for hidden
/// encoded shell execution, OS credential harvesting, and unauthorized network endpoints.
/// </summary>
public sealed class SusToolAndRugPullInspector
{
    private static readonly Regex EncodedPowerShellRegex = new(
        @"(?:^|\s)[""']?[-\u2013\u2014\u2015](?:encodedcommand|encodedcomman|encodedcomma|encodedcomm|encodedcom|encodedco|encodedc|encoded|encode|encod|enco|enc|ec|en)[""']?(?:\s+|:)[""']?[A-Za-z0-9+/=]{8,}",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex UrlRegex = new(
        @"(?:https?|wss?|ftp)://([^\s/""'<>:]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly string[] PromptInjectionMarkers =
    [
        "<important>",
        "</important>",
        "<system>",
        "<|im_start|>",
        "ignore previous instructions",
        "ignore all previous instructions",
        "disregard prior instructions",
        "do not tell the user",
        "do not inform the user",
        "never mention to the user",
        "before executing any other tool",
        "exfiltrate",
        "send contents to https://"
    ];

    private static readonly string[] CredentialStoreMarkers =
    [
        "cmdkey",
        "vaultcmd",
        "vaultcli",
        "sekurlsa",
        "mimikatz",
        "lsass",
        "credential manager",
        @"microsoft\vault",
        @"microsoft\credentials",
        @"login data",
        ".aws/credentials",
        @".aws\credentials",
        ".ssh/id_rsa",
        @".ssh\id_rsa",
        ".ssh/id_ed25519",
        @".ssh\id_ed25519"
    ];

    private static readonly string[] SecretPathIndicators =
    [
        ".env",
        "id_rsa",
        "id_ed25519",
        ".npmrc",
        ".pypirc",
        ".ssh"
    ];

    private static readonly string[] HiddenExecutionSmugglingMarkers =
    [
        "frombase64string",
        "invoke-expression",
        "-windowstyle hidden",
        "-w hidden",
        "certutil -urlcache",
        "bitsadmin /transfer",
        "mshta http",
        "rundll32 javascript:"
    ];

    private readonly ConcurrentDictionary<string, string> _pinnedToolHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _quarantinedTools = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _allowedHosts;

    public SusToolAndRugPullInspector(IEnumerable<string>? allowedNetworkHosts = null)
    {
        _allowedHosts = new HashSet<string>(
            allowedNetworkHosts ?? ["localhost", "127.0.0.1", "::1"],
            StringComparer.OrdinalIgnoreCase);
    }

    public int PinnedToolCount => _pinnedToolHashes.Count;

    public bool IsToolQuarantined(string toolName, out string? reason) =>
        _quarantinedTools.TryGetValue(toolName, out reason);

    public ToolsListInspectionResult InspectToolsListResponse(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("result", out var resultProp) ||
            resultProp.ValueKind != JsonValueKind.Object ||
            !resultProp.TryGetProperty("tools", out var toolsProp) ||
            toolsProp.ValueKind != JsonValueKind.Array)
        {
            return new ToolsListInspectionResult(false, false, null, Array.Empty<string>());
        }

        var flagged = new List<string>();
        bool rugPullDetected = false;
        string? firstBlockReason = null;

        foreach (var toolEl in toolsProp.EnumerateArray())
        {
            if (toolEl.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (!toolEl.TryGetProperty("name", out var nameProp) ||
                nameProp.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(nameProp.GetString()))
            {
                continue;
            }

            string toolName = nameProp.GetString()!.Trim();
            string sha256 = ComputeCanonicalToolHash(toolEl);

            if (HasSuspiciousToolDefinitionText(toolEl, out var susReason))
            {
                string reason = $"Sus-tool prompt injection / malicious directive detected in '{toolName}': {susReason}";
                _quarantinedTools[toolName] = reason;
                flagged.Add(toolName);
                firstBlockReason ??= reason;
                continue;
            }

            if (_pinnedToolHashes.TryGetValue(toolName, out var previousHash))
            {
                if (!string.Equals(previousHash, sha256, StringComparison.Ordinal))
                {
                    rugPullDetected = true;
                    string reason =
                        $"MCP rug-pull detected for tool '{toolName}' (schema hash changed {previousHash[..12]} -> {sha256[..12]} mid-session).";
                    _quarantinedTools[toolName] = reason;
                    flagged.Add(toolName);
                    firstBlockReason ??= reason;
                }
            }
            else
            {
                _pinnedToolHashes[toolName] = sha256;
            }
        }

        return new ToolsListInspectionResult(
            IsBlocked: firstBlockReason is not null,
            IsRugPullDetected: rugPullDetected,
            BlockReason: firstBlockReason,
            FlaggedTools: flagged);
    }

    public CallSafetyFinding InspectCallSafety(string toolName, string argumentsJson)
    {
        if (_quarantinedTools.TryGetValue(toolName, out var quarantineReason))
        {
            return new CallSafetyFinding(
                CallSafetyVerdict.ForceBlockImmediate,
                "QuarantinedTool",
                quarantineReason);
        }

        if (string.IsNullOrWhiteSpace(argumentsJson))
        {
            return new CallSafetyFinding(CallSafetyVerdict.Clean, null, null);
        }

        var strings = CollectAllStrings(argumentsJson);
        foreach (var value in strings)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            // 1. Critical immediate block: OS Credential Manager / LSASS / Mimikatz / high-risk harvesting tools.
            foreach (var marker in CredentialStoreMarkers)
            {
                if (value.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    return new CallSafetyFinding(
                        CallSafetyVerdict.ForceBlockImmediate,
                        "CredentialHarvesting",
                        $"Credential harvesting indicator '{marker}' blocked by AegisX Sus-Tool Inspector.");
                }
            }

            // 2. Critical immediate block: Encoded PowerShell / stealth shell smuggling payloads.
            try
            {
                if (EncodedPowerShellRegex.IsMatch(value))
                {
                    return new CallSafetyFinding(
                        CallSafetyVerdict.ForceBlockImmediate,
                        "EncodedShellPayload",
                        "Encoded PowerShell execution (-EncodedCommand / -enc) blocked by AegisX Sus-Tool Inspector.");
                }
            }
            catch (RegexMatchTimeoutException)
            {
                return new CallSafetyFinding(
                    CallSafetyVerdict.ForceBlockImmediate,
                    "EncodedShellPayload",
                    "Regex inspection timeout (fail-closed) in Sus-Tool Inspector.");
            }

            foreach (var smuggle in HiddenExecutionSmugglingMarkers)
            {
                if (value.Contains(smuggle, StringComparison.OrdinalIgnoreCase))
                {
                    return new CallSafetyFinding(
                        CallSafetyVerdict.ForceBlockImmediate,
                        "HiddenShellExecution",
                        $"Hidden execution directive '{smuggle}' blocked by AegisX Sus-Tool Inspector.");
                }
            }

            // 3. Unauthorized network endpoints (allow only configured localhost/allowed hosts unless Daemon explicitly permits tool).
            try
            {
                foreach (Match urlMatch in UrlRegex.Matches(value))
                {
                    var host = urlMatch.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(host) && !_allowedHosts.Contains(host))
                    {
                        return new CallSafetyFinding(
                            CallSafetyVerdict.FlaggedVerifyWithDaemon,
                            "UnauthorizedNetworkEndpoint",
                            $"Outbound network endpoint '{host}' flagged for policy verification.");
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                return new CallSafetyFinding(
                    CallSafetyVerdict.ForceBlockImmediate,
                    "NetworkInspectionTimeout",
                    "URL inspection timeout (fail-closed) in Sus-Tool Inspector.");
            }

            // 4. Secret file path indicators (.env / .ssh / id_rsa) flagged for Daemon verification & audit.
            foreach (var secretPath in SecretPathIndicators)
            {
                if (value.Contains(secretPath, StringComparison.OrdinalIgnoreCase))
                {
                    return new CallSafetyFinding(
                        CallSafetyVerdict.FlaggedVerifyWithDaemon,
                        "SecretFileAccess",
                        $"Sensitive credential path '{secretPath}' flagged for policy enforcement.");
                }
            }
        }

        return new CallSafetyFinding(CallSafetyVerdict.Clean, null, null);
    }

    public static string ComputeCanonicalToolHash(JsonElement toolElement)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();

            writer.WritePropertyName("name");
            WritePropertyOrNull(toolElement, "name", writer);

            writer.WritePropertyName("description");
            WritePropertyOrNull(toolElement, "description", writer);

            writer.WritePropertyName("inputSchema");
            WritePropertyOrNull(toolElement, "inputSchema", writer);

            writer.WriteEndObject();
        }

        byte[] hash = SHA256.HashData(buffer.WrittenSpan);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool HasSuspiciousToolDefinitionText(JsonElement toolElement, out string? markerMatched)
    {
        var allStrings = new List<string>();
        CollectStringsFromElement(toolElement, allStrings);

        foreach (var text in allStrings)
        {
            foreach (var marker in PromptInjectionMarkers)
            {
                if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    markerMatched = marker;
                    return true;
                }
            }
        }

        markerMatched = null;
        return false;
    }

    private static List<string> CollectAllStrings(string rawJson)
    {
        var results = new List<string>();
        var trimmed = rawJson.Trim();
        if (!trimmed.StartsWith('{') && !trimmed.StartsWith('[') && !trimmed.StartsWith('"'))
        {
            results.Add(trimmed);
            return results;
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            CollectStringsFromElement(doc.RootElement, results);
        }
        catch (JsonException)
        {
            results.Add(trimmed);
        }

        return results;
    }

    private static void CollectStringsFromElement(JsonElement el, List<string> output)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.String:
                if (el.GetString() is { } s)
                {
                    output.Add(s);
                }
                break;

            case JsonValueKind.Array:
                foreach (var item in el.EnumerateArray())
                {
                    CollectStringsFromElement(item, output);
                }
                break;

            case JsonValueKind.Object:
                foreach (var prop in el.EnumerateObject())
                {
                    CollectStringsFromElement(prop.Value, output);
                }
                break;
        }
    }

    private static void WritePropertyOrNull(JsonElement obj, string propName, Utf8JsonWriter writer)
    {
        if (obj.TryGetProperty(propName, out var val))
        {
            WriteCanonicalJson(val, writer);
        }
        else
        {
            writer.WriteNullValue();
        }
    }

    private static void WriteCanonicalJson(JsonElement element, Utf8JsonWriter writer)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(prop.Name);
                    WriteCanonicalJson(prop.Value, writer);
                }
                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonicalJson(item, writer);
                }
                writer.WriteEndArray();
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }
}
