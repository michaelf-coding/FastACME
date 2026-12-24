// Modified by the FastACME project from simple-acme.
using Azure;
using Azure.Security.KeyVault.Certificates;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Store certificates in Azure Key Vault
    /// </summary>
    [IPlugin.Plugin1<
        KeyVaultOptions, KeyVaultOptionsFactory, 
        DefaultCapability, KeyVaultJson, KeyVaultArguments>
        ("dbfa91e2-28c0-4b37-857c-df6575dbb388", 
        "KeyVault", "Store in Azure Key Vault", 
        Name = "Azure Key Vault", External = true, Provider = "Microsoft")]
    internal class KeyVault(KeyVaultOptions options, SecretServiceManager ssm, IProxyService proxyService, ILogService log) : IStorePlugin
    {
        public Task Delete(ICertificateInfo certificateInfo, IFriendlyNameInfo friendlyNameInfo) => Task.CompletedTask;

        public async Task<StoreInfo?> Save(ICertificateInfo certificateInfo, IFriendlyNameInfo friendlyNameInfo)
        {
            var client = await KeyVaultHelpers.CertificateClient(options, ssm, proxyService);
            var name = KeyVaultHelpers.CertificateName(options, friendlyNameInfo);
            if (certificateInfo.PrivateKey == null)
            {
                await Merge(client, name, certificateInfo);
            }
            else
            {
                await Import(client, name, certificateInfo);
            }
            return new StoreInfo()
            {
                Path = options.VaultName,
                Name = name
            };
        }

        private async Task Import(CertificateClient client, string name, ICertificateInfo certificateInfo)
        {
            var importOptions = new ImportCertificateOptions(name, certificateInfo.PfxBytes());
            var password = await ssm.EvaluateSecret(options.CertificatePassword);
            if (!string.IsNullOrWhiteSpace(password))
            {
                importOptions.Password = password;
            }
            try
            {
                _ = await client.ImportCertificateAsync(importOptions);
            }
            catch (Exception ex)
            {
                log.Error(ex, "Error importing certificate to KeyVault");
                throw;
            }
        }

        /// <summary>
        /// The private key is not available here, so the certificate has to
        /// complete a request that was created in the vault
        /// </summary>
        private async Task Merge(CertificateClient client, string name, ICertificateInfo certificateInfo)
        {
            var leaf = certificateInfo.Leaf.GetEncoded();
            try
            {
                if (await IsCurrent(client, name, leaf))
                {
                    log.Information("Certificate {name} is already in the key vault", name);
                    return;
                }
                _ = await client.MergeCertificateAsync(new MergeCertificateOptions(name,
                    [leaf, .. certificateInfo.Intermediates.Select(x => x.GetEncoded())]));
            }
            catch (Exception ex)
            {
                log.Error(ex, "Error completing certificate {name} in KeyVault. The vault must have a pending request with the key of this certificate. " +
                    "Use --nocache to start over with a new request.", name);
                throw;
            }
        }

        private static async Task<bool> IsCurrent(CertificateClient client, string name, byte[] leaf)
        {
            try
            {
                var current = await client.GetCertificateAsync(name);
                return current.Value.Cer?.AsSpan().SequenceEqual(leaf) == true;
            }
            catch (RequestFailedException ex) when (ex.Status == 404)
            {
                return false;
            }
        }
    }
}
