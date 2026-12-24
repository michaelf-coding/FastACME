// Modified by the FastACME project from simple-acme.
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using PKISharp.WACS.Clients;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;

namespace PKISharp.WACS.Plugins.TargetPlugins
{
    [IPlugin.Plugin1<
        CsrOptions, CsrOptionsFactory, 
        DefaultCapability, WacsJsonPlugins, CsrArguments>
        ("5C3DB0FB-840B-469F-B5A7-0635D8E9A93D", 
        CsrOptions.Trigger, "CSR created by another program", 
        Name = "Custom CSR")]
    internal class Csr(ILogService logService, CsrOptions options, ScriptClient scriptClient) : ITargetPlugin
    {
        /// <summary>
        /// Generate a Target based on a CSR created by a third party program
        /// either as a static file, or dynamically using a script
        /// </summary>
        /// <returns></returns>
        public async Task<Target?> Generate()
        {
            // Get raw CSR data
            var csrString = "";
            try
            {
                csrString = await GetCsrString();
            } 
            catch (Exception ex)
            {
                logService.Error(ex, "Unable to retrieve raw CSR");
                return null;
            }
 
            // Parse CSR data and extract identifiers
            List<Identifier> alternativeNames;
            DnsIdentifier? commonName;
            byte[] csrBytes;
            try
            {
                var pem = PemService.ParsePem<Pkcs10CertificationRequest>(csrString) ?? throw new Exception("Unable to construct Pkcs10CertificationRequest");
                var info = pem.GetCertificationRequestInfo();
                csrBytes = pem.GetEncoded();
                alternativeNames = [.. ParseSan(info)];
                var subjectName = ParseCn(info);
                if (subjectName != null && !alternativeNames.Contains(subjectName))
                {
                    alternativeNames.Add(subjectName);
                }
                if (alternativeNames.Count == 0)
                {
                    throw new Exception("The request contains no common name and no alternative names");
                }
                commonName = subjectName as DnsIdentifier;
            }
            catch (Exception ex)
            {
                logService.Error(ex, "Unable to parse CSR");
                return null;
            }

            // Create target
            var ret = new Target($"[{nameof(Csr)}] {options.CsrFile}", commonName, [new(alternativeNames)])
            {
                UserCsrBytes = csrBytes
            };

            // Read and parse PK
            if (!string.IsNullOrWhiteSpace(options.PkFile))
            {
                string pkString;
                try
                {
                    pkString = await File.ReadAllTextAsync(options.PkFile);
                }
                catch (Exception ex)
                {
                    logService.Error(ex, "Unable to read private key from {PkFile}", options.PkFile);
                    return null;
                }
                ret.PrivateKey = ParsePk(pkString);
                if (ret.PrivateKey == null)
                {
                    return null;
                }
            }
            return ret;
        }

        /// <summary>
        /// Get PEM encoded CSR from either of the supported sources
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        private async Task<string> GetCsrString()
        {
            // Read CSR
            if (!string.IsNullOrEmpty(options.CsrFile))
            {
                var ret = await File.ReadAllTextAsync(options.CsrFile);
                if (string.IsNullOrWhiteSpace(ret))
                {
                    throw new InvalidOperationException($"File {options.CsrFile} was empty");
                }
                return ret;
            }

            // Get CSR from script
            if (!string.IsNullOrEmpty(options.CsrScript))
            {
                var ret = await scriptClient.RunScript(options.CsrScript, options.CsrScriptArguments, []);
                if (!ret.Success)
                {
                    throw new InvalidOperationException($"Script {options.CsrScript} unable to run");
                }
                if (string.IsNullOrWhiteSpace(ret.Output))
                {
                    throw new InvalidOperationException($"Script {options.CsrScript} output was empty");
                }
                return ret.Output;
            }

            // Misconfiguration
            throw new InvalidOperationException($"Neither CsrFile nor CsrScript are configured");
        }

        /// <summary>
        /// Extract private key from PEM encoded file
        /// </summary>
        /// <param name="pkString"></param>
        /// <returns></returns>
        private AsymmetricKeyParameter? ParsePk(string pkString)
        {
            try
            {
                return PemService.ParsePem<object>(pkString) switch
                {
                    AsymmetricCipherKeyPair pair => pair.Private,
                    AsymmetricKeyParameter { IsPrivate: true } key => key,
                    _ => throw new InvalidDataException("No private key found")
                };
            }
            catch (Exception ex)
            {
                logService.Error(ex, "Unable to parse private key");
                return null;
            }
        }

        /// <summary>
        /// Get the common name, which is optional and
        /// may be a host name or an IP address
        /// </summary>
        /// <param name="info"></param>
        /// <returns></returns>
        private static Identifier? ParseCn(CertificationRequestInfo info)
        {
            var name = info.Subject.GetValueList(new DerObjectIdentifier("2.5.4.3")).Cast<string>().FirstOrDefault();
            return string.IsNullOrWhiteSpace(name) ? null : Identifier.Parse(name.Trim());
        }

        /// <summary>
        /// Parse the SAN names.
        /// Based on https://stackoverflow.com/questions/44824897/getting-subject-alternate-names-with-pkcs10certificationrequest
        /// </summary>
        /// <param name="info"></param>
        /// <returns></returns>
        private IEnumerable<Identifier> ParseSan(CertificationRequestInfo info)
        {
            var ret = new List<Identifier>();
            var extensionSequence = info.Attributes.OfType<DerSequence>()
                .Where(o => o.OfType<DerObjectIdentifier>().Any(oo => oo.Id == "1.2.840.113549.1.9.14"))
                .FirstOrDefault();
            if (extensionSequence == null)
            {
                return ret;
            }
            var extensionSet = extensionSequence.OfType<DerSet>().FirstOrDefault();
            if (extensionSet == null)
            {
                return ret;
            }
            var sequence = extensionSet.OfType<DerSequence>().FirstOrDefault();
            if (sequence == null)
            {
                return ret;
            }
            var derOctetString = GetAsn1ObjectRecursive<DerOctetString>(sequence, "2.5.29.17");
            if (derOctetString == null)
            {
                return ret;
            }
            var asn1object = Asn1Object.FromByteArray(derOctetString.GetOctets());
            var names = GeneralNames.GetInstance(asn1object);
            return names.GetNames().Select<GeneralName, Identifier>(x => x.TagNo switch {
                1 => new EmailIdentifier(x.Name.ToString()!),
                2 => new DnsIdentifier(x.Name.ToString()!),
                7 => new IpIdentifier(x.Name.ToString()!),
                _ => new UnknownIdentifier(x.Name.ToString()!)
            });
        }

        /// <summary>
        /// Helper method to parse ANS1
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="sequence"></param>
        /// <param name="id"></param>
        /// <returns></returns>
        private T? GetAsn1ObjectRecursive<T>(DerSequence sequence, string id) where T : Asn1Object
        {
            if (sequence.OfType<DerObjectIdentifier>().Any(o => o.Id == id))
            {
                return sequence.OfType<T>().First();
            }
            foreach (var subSequence in sequence.OfType<DerSequence>())
            {
                var value = GetAsn1ObjectRecursive<T>(subSequence, id);
                if (value != default(T))
                {
                    return value;
                }
            }
            return default;
        }
    }
}
