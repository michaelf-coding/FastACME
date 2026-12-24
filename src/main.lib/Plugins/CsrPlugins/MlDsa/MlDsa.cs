using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;

namespace PKISharp.WACS.Plugins.CsrPlugins
{
    /// <summary>
    /// Post-quantum signature keys (FIPS 204), as required for Merkle Tree Certificates
    /// </summary>
    [IPlugin.Plugin1<
        MlDsaOptions, CsrPluginOptionsFactory<MlDsaOptions, MlDsaArguments>,
        DefaultCapability, WacsJsonPlugins, MlDsaArguments>
        ("7730afff-a938-4cdb-8634-838dcc6e3625",
        "MLDSA", "Generate an ML-DSA (post-quantum) public/private key pair",
        Name = "ML-DSA")]
    internal class MlDsa(
        ILogService log,
        ISettings settings,
        ProtectedStringFactory psFactory,
        MlDsaOptions options) : CsrPlugin<MlDsaOptions>(log, settings, psFactory, options)
    {
        /// <summary>
        /// Generate new ML-DSA key pair
        /// </summary>
        /// <returns></returns>
        internal override AsymmetricCipherKeyPair GenerateNewKeyPair()
        {
            var parameters = GetParameters(_settings.Csr.MlDsa.ParameterSet);
            _log.Verbose("Generating private key using parameter set {parameterSet}", parameters.Name);
            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();

            // The seed is the one private key encoding that all common TLS
            // libraries read. Some of them reject the expanded key.
            var privateKey = ((MLDsaPrivateKeyParameters)pair.Private).
                WithPreferredFormat(MLDsaPrivateKeyParameters.Format.SeedOnly);
            return new AsymmetricCipherKeyPair(pair.Public, privateKey);
        }

        /// <summary>
        /// Find the configured parameter set. Another key type than the
        /// configured one should never be used without the user knowing.
        /// </summary>
        /// <param name="name"></param>
        /// <returns></returns>
        private static MLDsaParameters GetParameters(string name) =>
            name.Trim().ToUpperInvariant() switch
            {
                "ML-DSA-44" => MLDsaParameters.ml_dsa_44,
                "ML-DSA-65" => MLDsaParameters.ml_dsa_65,
                "ML-DSA-87" => MLDsaParameters.ml_dsa_87,
                _ => throw new InvalidOperationException(
                    $"Unknown value {name} for Csr.MlDsa.ParameterSet, use ML-DSA-44, ML-DSA-65 or ML-DSA-87")
            };

        /// <summary>
        /// The signature algorithm follows from the key, which can be a reused
        /// one that was generated using another parameter set.
        /// </summary>
        /// <param name="privateKey"></param>
        /// <returns></returns>
        protected override string GetSignatureAlgorithm(AsymmetricKeyParameter privateKey) =>
            privateKey is MLDsaPrivateKeyParameters key ? key.Parameters.Name : GetSignatureAlgorithm();

        public override string GetSignatureAlgorithm() => GetParameters(_settings.Csr.MlDsa.ParameterSet).Name;
    }
}
