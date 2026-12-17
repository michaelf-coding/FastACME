// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients
{
    internal class UpdateClient(ILogService log, IProxyService proxy)
    {
        private const string LatestRelease = "https://api.github.com/repos/michaelf-coding/FastACME/releases/latest";
        private const string Releases = VersionService.RepositoryUrl + "/releases";

        public async Task CheckNewVersion()
        {
            try
            {
                using var httpClient = await proxy.GetHttpClient();
                using var response = await httpClient.GetAsync(LatestRelease);
                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    log.Information("No public FastACME release was found. Check {url}", Releases);
                    return;
                }
                response.EnsureSuccessStatusCode();
                var json = await response.Content.ReadAsStringAsync();
                var data = JsonSerializer.Deserialize(json, WacsJson.Insensitive.VersionCheckData);
                if (!Version.TryParse(data?.Tag?.TrimStart('v', 'V'), out var latestVersion))
                {
                    log.Warning("Unable to compare FastACME versions. Check {url}", Releases);
                    return;
                }
                if (latestVersion > VersionService.SoftwareVersion)
                {
                    log.Warning("FastACME {latestVersion} is available at {url}", latestVersion, Releases);
                }
                else
                {
                    log.Information("No newer FastACME release is available.");
                }
            } 
            catch (Exception ex)
            {
                log.Error(ex, "Version check failed");
            }
        }

        internal class VersionCheckData
        {
            [JsonPropertyName("tag_name")]
            public string? Tag { get; set; }
        }
    }
}
