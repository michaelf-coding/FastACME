using Azure;
using Azure.Security.KeyVault.Certificates;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Target = PKISharp.WACS.DomainObjects.Target;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Create the private key and the certificate request in the key vault. The
    /// store plugin completes the certificate, the key never leaves the vault.
    /// </summary>
    [IPlugin.Plugin1<
        KeyVaultCsrOptions, KeyVaultCsrOptionsFactory,
        DefaultCapability, KeyVaultCsrJson, KeyVaultCsrArguments>
        ("6dad95a0-5199-4ff1-8de5-ffc7b5c73544",
        "KeyVault", "Generate the private key in Azure Key Vault",
        Name = "Azure Key Vault", External = true, Provider = "Microsoft")]
    internal class KeyVaultCsr(
        KeyVaultCsrOptions options,
        Renewal renewal,
        Order order,
        SecretServiceManager ssm,
        IProxyService proxyService,
        ISettings settings,
        ILogService log) : ICsrPlugin
    {
        private const string InProgress = "inProgress";

        public Task<AsymmetricCipherKeyPair?> GetKeys() => Task.FromResult<AsymmetricCipherKeyPair?>(null);

        public async Task<Pkcs10CertificationRequest> GenerateCsr(Target target, string? keyFile)
        {
            var stores = renewal.StorePluginOptions.OfType<KeyVaultOptions>().ToList();
            if (stores.Count != 1)
            {
                throw new InvalidOperationException(
                    "A private key in Azure Key Vault requires exactly one Azure Key Vault store in the renewal, " +
                    $"but {stores.Count} are configured. Add --store keyvault.");
            }
            var names = Names(target);
            var policy = Policy(target);
            var client = await KeyVaultHelpers.CertificateClient(stores[0], ssm, proxyService);
            var name = KeyVaultHelpers.CertificateName(stores[0], order);

            // The vault accepts one request at a time. Continue with the one of
            // an earlier attempt, but leave requests of others alone.
            var pending = await Pending(client, name);
            if (pending != null)
            {
                var existing = pending.Csr == null ? null : new Pkcs10CertificationRequest(pending.Csr);
                if (existing == null || !Matches(existing, names, policy))
                {
                    throw new InvalidOperationException(
                        $"Certificate {name} in the key vault has a pending request for other names or another type of key. " +
                        "Delete the pending operation in the Azure portal or choose another certificate name.");
                }
                log.Information("Continue with the pending request for certificate {name} in the key vault", name);
                return existing;
            }

            log.Information("Creating private key for certificate {name} in the key vault", name);
            var operation = await client.StartCreateCertificateAsync(name, policy, preserveCertificateOrder: true);
            var bytes = operation.Properties?.Csr ??
                (await Pending(client, name))?.Csr ??
                throw new InvalidOperationException("The key vault did not provide a certificate request.");
            var csr = new Pkcs10CertificationRequest(bytes);
            return Matches(csr, names, policy) ? csr :
                throw new InvalidOperationException("The certificate request from the key vault does not match the renewal.");
        }

        private static async Task<CertificateOperationProperties?> Pending(CertificateClient client, string name)
        {
            try
            {
                var operation = await client.GetCertificateOperationAsync(name);
                return string.Equals(operation.Properties?.Status, InProgress, StringComparison.OrdinalIgnoreCase) ? operation.Properties : null;
            }
            catch (RequestFailedException ex) when (ex.Status == (int)HttpStatusCode.NotFound)
            {
                return null;
            }
        }

        private CertificatePolicy Policy(Target target)
        {
            var san = new SubjectAlternativeNames();
            foreach (var identifier in target.GetRequestIdentifiers())
            {
                switch (identifier)
                {
                    case DnsIdentifier dns:
                        san.DnsNames.Add(dns.Host.Punycode);
                        break;
                    case IpIdentifier ip:
                        san.IpAddresses.Add(ip.Value);
                        break;
                    default:
                        throw new InvalidOperationException($"Azure Key Vault cannot create a request for {identifier.Type} identifiers.");
                }
            }
            var policy = target.CommonName is DnsIdentifier commonName ?
                new CertificatePolicy(WellKnownIssuerNames.Unknown, $"CN={commonName.Host.Punycode}", san) :
                new CertificatePolicy(WellKnownIssuerNames.Unknown, san);
            policy.ContentType = CertificateContentType.Pkcs12;
            policy.Exportable = options.Exportable == true;
            policy.ReuseKey = options.ReusePrivateKey == true;
            policy.EnhancedKeyUsage.Add("1.3.6.1.5.5.7.3.1"); // Server authentication
            policy.KeyUsage.Add(CertificateKeyUsage.DigitalSignature);
            if (options.KeyType is KeyVaultCsrOptions.Ec or KeyVaultCsrOptions.EcHsm)
            {
                policy.KeyType = options.KeyType == KeyVaultCsrOptions.Ec ? CertificateKeyType.Ec : CertificateKeyType.EcHsm;
                (policy.KeyCurveName, policy.KeySize) = settings.Csr.Ec.CurveName.Trim().ToLowerInvariant() switch
                {
                    "secp256r1" or "prime256v1" or "p-256" => (CertificateKeyCurveName.P256, 256),
                    "secp384r1" or "p-384" => (CertificateKeyCurveName.P384, 384),
                    "secp521r1" or "p-521" => (CertificateKeyCurveName.P521, 521),
                    var curve => throw new InvalidOperationException($"Azure Key Vault does not support the curve {curve}. Change Csr.Ec.CurveName.")
                };
            }
            else
            {
                policy.KeyType = options.KeyType == KeyVaultCsrOptions.RsaHsm ? CertificateKeyType.RsaHsm : CertificateKeyType.Rsa;
                policy.KeyUsage.Add(CertificateKeyUsage.KeyEncipherment);
                policy.KeySize = settings.Csr.Rsa.KeyBits switch
                {
                    2048 or 3072 or 4096 => settings.Csr.Rsa.KeyBits,
                    var bits => throw new InvalidOperationException($"Azure Key Vault does not support RSA keys of {bits} bits. Change Csr.Rsa.KeyBits.")
                };
            }
            return policy;
        }

        /// <summary>
        /// Names in the shape used to compare them with a request
        /// </summary>
        private static HashSet<string> Names(Target target) =>
            [.. target.GetRequestIdentifiers().Select(x => x switch
            {
                DnsIdentifier dns => dns.Host.Punycode.ToLowerInvariant(),
                IpIdentifier => IPAddress.Parse(x.Value).ToString(),
                _ => x.Value
            })];

        private static bool Matches(Pkcs10CertificationRequest csr, HashSet<string> names, CertificatePolicy policy)
        {
            var key = csr.GetPublicKey() switch
            {
                RsaKeyParameters rsa => (Rsa: true, Size: rsa.Modulus.BitLength),
                ECPublicKeyParameters ec => (Rsa: false, Size: ec.Parameters.Curve.FieldSize),
                _ => (Rsa: false, Size: 0)
            };
            var expected = (Rsa: policy.KeyType == CertificateKeyType.Rsa || policy.KeyType == CertificateKeyType.RsaHsm, Size: policy.KeySize);
            var san = csr.GetRequestedExtensions()?.GetExtension(X509Extensions.SubjectAlternativeName);
            if (key != expected || san == null)
            {
                return false;
            }
            var found = GeneralNames.GetInstance(san.GetParsedValue()).GetNames().Select(x => x.TagNo switch
            {
                GeneralName.DnsName => x.Name.ToString()?.ToLowerInvariant(),
                GeneralName.IPAddress => new IPAddress(Org.BouncyCastle.Asn1.Asn1OctetString.GetInstance(x.Name).GetOctets()).ToString(),
                _ => null
            });
            return names.SetEquals(found.OfType<string>());
        }
    }
}
