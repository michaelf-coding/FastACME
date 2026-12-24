using Azure;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using PKISharp.WACS.Configuration.Settings.Types.Secrets;
using PKISharp.WACS.Plugins.Azure.Common;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.SecretPlugins
{
    /// <summary>
    /// Read secrets from Azure Key Vault. Manage them with the tools of Azure,
    /// so that this program only needs permission to read.
    /// </summary>
    internal class KeyVaultSecretProvider(
        ILogService log,
        ISettings settings,
        IProxyService proxyService,
        ProtectedStringFactory psFactory,
        SecretServiceManager ssm) : ISecretProvider
    {
        private static readonly AsyncLocal<bool> _signingIn = new();
        private SecretClient? _client;

        public string Prefix => "keyvault";

        public async Task<string?> GetSecret(string? key)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                return null;
            }
            _client ??= await CreateClient();
            try
            {
                var secret = await _client.GetSecretAsync(key);
                return secret.Value.Value;
            }
            catch (RequestFailedException ex) when (ex.Status == (int)HttpStatusCode.NotFound)
            {
                log.Error("A referenced secret does not exist in the Azure key vault");
                return null;
            }
        }

        private async Task<SecretClient> CreateClient()
        {
            // The proxy password or the credentials for the vault may themselves
            // be a reference, but not to this vault.
            if (_signingIn.Value)
            {
                throw new InvalidOperationException("The proxy password and the credentials for Azure Key Vault cannot be stored in the same key vault.");
            }
            _signingIn.Value = true;
            try
            {
                var options = new Options(settings.Secrets.KeyVault, psFactory);
                if (!options.Complete)
                {
                    throw new InvalidOperationException("Specify the vault and the credentials in the Secrets.KeyVault section of settings.json.");
                }
                var httpClient = await proxyService.GetSensitiveHttpClient();
                return new SecretClient(
                    AzureEnvironments.VaultUri(options.VaultName, options.AzureEnvironment),
                    await new AzureHelpers(options, ssm).GetTokenCredential(httpClient),
                    new SecretClientOptions() { Transport = new HttpClientTransport(httpClient) });
            }
            finally
            {
                _signingIn.Value = false;
            }
        }

        private class Options(IKeyVaultSecretsSettings? settings, ProtectedStringFactory psFactory) : IAzureOptionsCommon
        {
            public string? VaultName { get; set; } = settings?.VaultName;
            public string? AzureEnvironment { get; set; } = settings?.AzureEnvironment;
            public bool UseMsi { get; set; } = settings?.UseManagedIdentity == true;
            public string? TenantId { get; set; } = settings?.TenantId;
            public string? ClientId { get; set; } = settings?.ClientId;
            public ProtectedString? Secret { get; set; } = psFactory.Protect(settings?.ClientSecret);
            public string? ClientCertificate { get; set; } = settings?.Certificate;
            public ProtectedString? ClientCertificatePassword { get; set; } = psFactory.Protect(settings?.CertificatePassword);

            public bool Complete =>
                !string.IsNullOrWhiteSpace(VaultName) &&
                (UseMsi || (!string.IsNullOrWhiteSpace(TenantId) && !string.IsNullOrWhiteSpace(ClientId) &&
                    (!string.IsNullOrWhiteSpace(ClientCertificate) || !string.IsNullOrWhiteSpace(Secret?.Value))));
        }
    }
}
