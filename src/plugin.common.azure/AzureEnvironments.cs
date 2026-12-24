using System;
using System.Collections.Generic;
using System.Linq;

namespace PKISharp.WACS.Plugins.Azure.Common
{
    public static class AzureEnvironments
    {
        public const string AzureCloud = "AzureCloud";

        public const string AzureChinaCloud = "AzureChinaCloud";

        public const string AzureUSGovernment = "AzureUSGovernment";

        public const string AzureGermanCloud = "AzureGermanCloud";

        public static IReadOnlyDictionary<string, string> ResourceManagerUrls()
        {
            return new Dictionary<string, string>()
            {
                   [AzureCloud] = "https://management.azure.com",
                   [AzureChinaCloud] = "https://management.chinacloudapi.cn",
                   [AzureUSGovernment] = "https://management.usgovcloudapi.net",
                   [AzureGermanCloud] = "https://management.microsoftazure.de",
            }.AsReadOnly();
        }

        /// <summary>
        /// Address of a vault, from its name or from the full address
        /// </summary>
        /// <param name="vault"></param>
        /// <param name="environment"></param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public static Uri VaultUri(string? vault, string? environment)
        {
            vault = vault?.Trim();
            if (!string.IsNullOrEmpty(vault) && vault.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            {
                var suffix = environment switch
                {
                    AzureChinaCloud => "vault.azure.cn",
                    AzureUSGovernment => "vault.usgovcloudapi.net",
                    AzureGermanCloud => "vault.microsoftazure.de",
                    _ => "vault.azure.net"
                };
                return new Uri($"https://{vault}.{suffix}/");
            }
            if (Uri.TryCreate(vault, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0)
            {
                return new Uri(uri.GetLeftPart(UriPartial.Authority));
            }
            throw new InvalidOperationException("Specify the name of the key vault or its address, for example https://name.vault.azure.net.");
        }
    }
}
