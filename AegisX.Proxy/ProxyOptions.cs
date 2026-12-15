using System.Collections.Generic;

namespace AegisX.Proxy;

public class ProxyOptions
{
    public const int DefaultMaxActiveProcesses = 32;

    public string ProjectID { get; set; } = string.Empty;
    public string AgentID { get; set; } = string.Empty;
    public string TargetCommand { get; set; } = string.Empty;
    public List<string> TargetArgs { get; set; } = new();
    public int MaxActiveProcesses { get; set; } = DefaultMaxActiveProcesses;
}
