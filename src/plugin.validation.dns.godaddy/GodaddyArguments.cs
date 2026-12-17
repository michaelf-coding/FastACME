// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    public class GodaddyArguments : BaseArguments
    {
        [CommandLine(Description = "GoDaddy personal access token with domains.domain:read and domains.dns:update for automatic TXT cleanup.", Secret = true)]
        public string? GodaddyToken { get; set; }

        [CommandLine(Description = "Legacy GoDaddy API key. Requires manual TXT cleanup.", Secret = true)]
        public string? ApiKey { get; set; }

        [CommandLine(Description = "GoDaddy API secret.", Secret = true)]
        public string? ApiSecret { get; set; }
    }
}
