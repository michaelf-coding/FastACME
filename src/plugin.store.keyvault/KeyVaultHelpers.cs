using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Certificates;
using PKISharp.WACS.Plugins.Azure.Common;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Shared between the plugin that creates the request and the one that
    /// stores the certificate, because both work on the same certificate
    /// </summary>
    internal static class KeyVaultHelpers
    {
        private const int MaxNameLength = 127;

        public static async Task<CertificateClient> CertificateClient(KeyVaultOptions options, SecretServiceManager ssm, IProxyService proxyService)
        {
            var httpClient = await proxyService.GetSensitiveHttpClient();
            return new CertificateClient(
                AzureEnvironments.VaultUri(options.VaultName, options.AzureEnvironment),
                await new AzureHelpers(options, ssm).GetTokenCredential(httpClient),
                new CertificateClientOptions() { Transport = new HttpClientTransport(httpClient) });
        }

        /// <summary>
        /// Name of the certificate in the vault. Only letters, digits and
        /// hyphens are allowed, but the default is the friendly name.
        /// </summary>
        public static string CertificateName(KeyVaultOptions options, IFriendlyNameInfo friendlyNameInfo)
        {
            var configured = string.IsNullOrWhiteSpace(options.CertificateName) ? null : options.CertificateName.Trim();
            var ret = "";
            foreach (var c in friendlyNameInfo.GetIntermediate(configured).Replace("*", "wildcard"))
            {
                if (char.IsAsciiLetterOrDigit(c) || c == '-')
                {
                    ret += c;
                }
                else if (ret.Length > 0 && ret[^1] != '-')
                {
                    ret += '-';
                }
            }
            if (ret.Length > MaxNameLength)
            {
                ret = ret[..MaxNameLength];
            }
            ret = ret.TrimEnd('-');
            return ret.Length > 0 ? ret : throw new System.InvalidOperationException("Specify a name for the certificate in the key vault with letters, digits and hyphens.");
        }
    }
}
