using System.Text.Json;
using AegisX.Daemon.Contracts;

namespace AegisX.McpProxy.Configuration;

public sealed class McpProxyOptions
{
    public const string SectionName = "AegisXProxy";

    public string PipeEndpoint { get; set; } = PipeEndpointHelper.DefaultEndpoint;
    public bool ScopeEndpointByUserSid { get; set; } = false;
    public string LogDirectory { get; set; } = @"%LocalAppData%\AegisX\logs";
    public int ConnectTimeoutMs { get; set; } = 3000;
    public int HeartbeatIntervalMs { get; set; } = 5000;
    public bool FailClosedOnDaemonDisconnect { get; set; } = true;
    public bool UseWindowsJobObjects { get; set; } = true;
    public bool EnableSusToolInspection { get; set; } = true;
    public bool TerminateUpstreamOnRugPull { get; set; } = true;
    public List<string> AllowedNetworkHosts { get; set; } = ["localhost", "127.0.0.1", "::1"];

    public string ResolvePipeEndpoint() =>
        PipeEndpointHelper.ResolveEndpoint(PipeEndpoint, ScopeEndpointByUserSid);

    public string GetExpandedLogDirectory()
    {
        var raw = string.IsNullOrWhiteSpace(LogDirectory)
            ? @"%LocalAppData%\AegisX\logs"
            : LogDirectory.Trim();

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            raw = raw.Replace("%LOCALAPPDATA%", localAppData, StringComparison.OrdinalIgnoreCase);
        }

        var expanded = Environment.ExpandEnvironmentVariables(raw).Trim();
        return string.IsNullOrWhiteSpace(expanded) && !string.IsNullOrWhiteSpace(localAppData)
            ? Path.Combine(localAppData, "AegisX", "logs")
            : expanded;
    }

    public McpProxyOptions Clone() => new()
    {
        PipeEndpoint = PipeEndpoint,
        ScopeEndpointByUserSid = ScopeEndpointByUserSid,
        LogDirectory = LogDirectory,
        ConnectTimeoutMs = ConnectTimeoutMs,
        HeartbeatIntervalMs = HeartbeatIntervalMs,
        FailClosedOnDaemonDisconnect = FailClosedOnDaemonDisconnect,
        UseWindowsJobObjects = UseWindowsJobObjects,
        EnableSusToolInspection = EnableSusToolInspection,
        TerminateUpstreamOnRugPull = TerminateUpstreamOnRugPull,
        AllowedNetworkHosts = [.. AllowedNetworkHosts]
    };

    public bool TryValidate(out string? error)
    {
        if (!PipeEndpointHelper.TryExtractPipeName(PipeEndpoint, out _, out var pipeError))
        {
            error = $"Invalid PipeEndpoint '{PipeEndpoint}': {pipeError}";
            return false;
        }

        if (ConnectTimeoutMs < 100)
        {
            error = $"ConnectTimeoutMs must be >= 100 (got {ConnectTimeoutMs}).";
            return false;
        }

        if (HeartbeatIntervalMs < 500)
        {
            error = $"HeartbeatIntervalMs must be >= 500 (got {HeartbeatIntervalMs}).";
            return false;
        }

        error = null;
        return true;
    }

    public static McpProxyOptions LoadFromAppSettings(string? baseDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(baseDirectory) ? AppContext.BaseDirectory : baseDirectory;
        var path = Path.Combine(dir, "appsettings.json");
        if (!File.Exists(path))
        {
            return new McpProxyOptions();
        }

        try
        {
            var json = File.ReadAllText(path);
            return LoadFromJson(json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new McpProxyOptions();
        }
    }

    public static McpProxyOptions LoadFromJson(string json)
    {
        var options = new McpProxyOptions();
        if (string.IsNullOrWhiteSpace(json))
        {
            return options;
        }

        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return options;
        }

        if (!TryGetPropertyCaseInsensitive(doc.RootElement, SectionName, out var section) ||
            section.ValueKind != JsonValueKind.Object)
        {
            return options;
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(PipeEndpoint), out var pipeEl) &&
            pipeEl.ValueKind == JsonValueKind.String &&
            !string.IsNullOrWhiteSpace(pipeEl.GetString()))
        {
            options.PipeEndpoint = pipeEl.GetString()!.Trim();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(ScopeEndpointByUserSid), out var sidEl) &&
            sidEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            options.ScopeEndpointByUserSid = sidEl.GetBoolean();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(LogDirectory), out var logEl) &&
            logEl.ValueKind == JsonValueKind.String &&
            !string.IsNullOrWhiteSpace(logEl.GetString()))
        {
            options.LogDirectory = logEl.GetString()!.Trim();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(ConnectTimeoutMs), out var connectEl) &&
            connectEl.ValueKind == JsonValueKind.Number &&
            connectEl.TryGetInt32(out var connectTimeout))
        {
            options.ConnectTimeoutMs = connectTimeout;
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(HeartbeatIntervalMs), out var hbEl) &&
            hbEl.ValueKind == JsonValueKind.Number &&
            hbEl.TryGetInt32(out var heartbeatInterval))
        {
            options.HeartbeatIntervalMs = heartbeatInterval;
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(FailClosedOnDaemonDisconnect), out var failClosedEl) &&
            failClosedEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            options.FailClosedOnDaemonDisconnect = failClosedEl.GetBoolean();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(UseWindowsJobObjects), out var jobEl) &&
            jobEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            options.UseWindowsJobObjects = jobEl.GetBoolean();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(EnableSusToolInspection), out var susEl) &&
            susEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            options.EnableSusToolInspection = susEl.GetBoolean();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(TerminateUpstreamOnRugPull), out var killRugEl) &&
            killRugEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            options.TerminateUpstreamOnRugPull = killRugEl.GetBoolean();
        }

        if (TryGetPropertyCaseInsensitive(section, nameof(AllowedNetworkHosts), out var hostsEl) &&
            hostsEl.ValueKind == JsonValueKind.Array)
        {
            options.AllowedNetworkHosts.Clear();
            foreach (var item in hostsEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                {
                    options.AllowedNetworkHosts.Add(item.GetString()!.Trim());
                }
            }
        }

        return options;
    }

    private static bool TryGetPropertyCaseInsensitive(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value))
        {
            return true;
        }

        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }
}
