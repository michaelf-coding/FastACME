// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    public class DreamhostArguments: BaseArguments
    {
        [CommandLine(Description = "DreamHost v1 API key with full DNS access.", Secret = true)]
        public string? ApiKey { get; set; }
    }
}
