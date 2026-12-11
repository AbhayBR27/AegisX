using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AegisX.Proxy
{
    internal class ProxyOptions
    {
        public string ProjectID { get; set; } = string.Empty;
        public string AgentID { get; set; } = string.Empty;
        public string TargetCommand { get; set; } = string.Empty;
        public List<string> TargetArgs { get; set; } = new();
    }
}
