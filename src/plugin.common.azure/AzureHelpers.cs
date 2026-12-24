using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.ResourceManager;
using PKISharp.WACS.Services;
using System;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.Azure.Common
{
    public class AzureHelpers(
        IAzureOptionsCommon options,
        SecretServiceManager ssm)
    {

        /// <summary>
        /// Retrieve active directory settings based on the current Azure environment
        /// </summary>
        /// <returns></returns>
        private ArmEnvironment ArmEnvironment
        {
            get {
                if (string.IsNullOrWhiteSpace(options.AzureEnvironment))
                {
                    return ArmEnvironment.AzurePublicCloud;
                }
                return options.AzureEnvironment switch
                {
                    AzureEnvironments.AzureChinaCloud => ArmEnvironment.AzureChina,
                    AzureEnvironments.AzureUSGovernment => ArmEnvironment.AzureGovernment,
                    AzureEnvironments.AzureGermanCloud => ArmEnvironment.AzureGermany,
                    AzureEnvironments.AzureCloud => ArmEnvironment.AzurePublicCloud,
                    null => ArmEnvironment.AzurePublicCloud,
                    "" => ArmEnvironment.AzurePublicCloud,
                    _ => new ArmEnvironment(new Uri(options.AzureEnvironment), options.AzureEnvironment)
                };
            }
        }

        /// <summary>
        /// Token endpoint may be different based on chosen region
        /// </summary>
        /// <returns></returns>
        private Uri AzureAuthorityHost
        {
            get
            {
                if (ArmEnvironment == ArmEnvironment.AzureChina)
                {
                    return AzureAuthorityHosts.AzureChina;
                }
                else if (ArmEnvironment == ArmEnvironment.AzureGovernment)
                {
                    return AzureAuthorityHosts.AzureGovernment;
                }
                return AzureAuthorityHosts.AzurePublicCloud;
            }
        }

        /// <summary>
        /// Create the right type of TokenCredential based on user preferences
        /// </summary>
        /// <param name="client">Client for requests to Entra ID, which follows the proxy
        /// settings. Managed identities use an address on the machine itself instead.</param>
        public async Task<TokenCredential> GetTokenCredential(HttpClient client)
        {
            var credentialOptions = new ManagedIdentityCredentialOptions() { AuthorityHost = AzureAuthorityHost };
            if (options.UseMsi && string.IsNullOrEmpty(options.ClientId))
            {
                return new ManagedIdentityCredential(credentialOptions);
            }
            if (options.UseMsi && !string.IsNullOrEmpty(options.ClientId))
            {
                var clientId = ManagedIdentityId.FromUserAssignedClientId(options.ClientId);
                credentialOptions = new ManagedIdentityCredentialOptions(clientId) { AuthorityHost = AzureAuthorityHost };
                return new ManagedIdentityCredential(credentialOptions);
            }
            if (!string.IsNullOrWhiteSpace(options.ClientCertificate))
            {
                var password = await ssm.EvaluateSecret(options.ClientCertificatePassword?.Value);
                return new ClientCertificateCredential(
                    options.TenantId,
                    options.ClientId,
                    AzureClientCertificate.Load(options.ClientCertificate, password),
                    new ClientCertificateCredentialOptions()
                    {
                        AuthorityHost = AzureAuthorityHost,
                        Transport = new HttpClientTransport(client)
                    });
            }
            var clientSecret = await ssm.EvaluateSecret(options.Secret?.Value);
            return new ClientSecretCredential(
                    options.TenantId,
                    options.ClientId,
                    clientSecret,
                    new ClientSecretCredentialOptions()
                    {
                        AuthorityHost = AzureAuthorityHost,
                        Transport = new HttpClientTransport(client)
                    });
        }

        public ArmClientOptions ArmOptions(HttpClient client)
        {
            return new ArmClientOptions()
            {
                Environment = ArmEnvironment,
                Transport = new HttpClientTransport(client)
            };
        }
    }
}
