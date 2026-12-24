using PKISharp.WACS.Configuration;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [JsonSerializable(typeof(KeyVaultCsrOptions))]
    internal partial class KeyVaultCsrJson : JsonSerializerContext
    {
        public KeyVaultCsrJson(WacsJsonPluginsOptionsFactory optionsFactory) : base(optionsFactory.Options) { }
    }

    internal class KeyVaultCsrOptions : CsrPluginOptions
    {
        public const string Rsa = "rsa";
        public const string RsaHsm = "rsa-hsm";
        public const string Ec = "ec";
        public const string EcHsm = "ec-hsm";

        /// <summary>
        /// One of the constants above, null for the default (RSA)
        /// </summary>
        public string? KeyType { get; set; }

        /// <summary>
        /// Allow the private key to be read from the vault
        /// </summary>
        public bool? Exportable { get; set; }

        [JsonIgnore]
        public override bool ExternalKey => true;

        public override void Show(IInputService input)
        {
            base.Show(input);
            input.Show("KeyType", KeyType ?? Rsa);
            input.Show("Exportable", Exportable == true ? "Yes" : "No");
        }
    }

    internal class KeyVaultCsrArguments : CsrArguments
    {
        [CommandLine(Description = "Type of key to create in the key vault. Valid inputs are rsa (default), ec, " +
            "and rsa-hsm or ec-hsm for a vault with the premium tier. The size and curve are those in settings.json.")]
        public string? KeyVaultKeyType { get; set; }

        [CommandLine(Description = "Allow the private key to be exported from the key vault. " +
            "Required for Azure services that use a copy of the certificate, such as App Service and Application Gateway.")]
        public bool KeyVaultExportable { get; set; }
    }

    internal class KeyVaultCsrOptionsFactory(ArgumentsInputService arguments) :
        CsrPluginOptionsFactory<KeyVaultCsrOptions, KeyVaultCsrArguments>(arguments)
    {
        private readonly ArgumentsInputService _arguments = arguments;

        private static readonly Dictionary<string, string> _keyTypes = new()
        {
            [KeyVaultCsrOptions.Rsa] = "RSA key",
            [KeyVaultCsrOptions.Ec] = "Elliptic curve key",
            [KeyVaultCsrOptions.RsaHsm] = "RSA key in a hardware security module (premium tier)",
            [KeyVaultCsrOptions.EcHsm] = "Elliptic curve key in a hardware security module (premium tier)"
        };

        private ArgumentResult<string?> KeyType => _arguments.
            GetLowerString<KeyVaultCsrArguments>(x => x.KeyVaultKeyType).
            WithDefault(KeyVaultCsrOptions.Rsa).
            DefaultAsNull().
            Validate(x => Task.FromResult(x == null || _keyTypes.ContainsKey(x)), $"use one of {string.Join(", ", _keyTypes.Keys)}");

        private ArgumentResult<bool?> Exportable => _arguments.
            GetBool<KeyVaultCsrArguments>(x => x.KeyVaultExportable).
            WithDefault(false).
            DefaultAsNull();

        public override async Task<KeyVaultCsrOptions?> Default()
        {
            var ret = await base.Default();
            if (ret == null)
            {
                return null;
            }
            if (ret.OcspMustStaple == true)
            {
                throw new InvalidOperationException("Azure Key Vault cannot create requests with the OCSP Must Staple extension.");
            }
            ret.KeyType = await KeyType.GetValue();
            ret.Exportable = await Exportable.GetValue();
            return ret;
        }

        public override async Task<KeyVaultCsrOptions?> Aquire(IInputService input, RunLevel runLevel)
        {
            var ret = await Default();
            if (ret == null)
            {
                return null;
            }
            var current = ret.KeyType ?? KeyVaultCsrOptions.Rsa;
            var chosen = await input.ChooseRequired("Which type of key do you want to use?", _keyTypes,
                x => Choice.Create(x.Key, description: x.Value, @default: x.Key == current));
            ret.KeyType = chosen == KeyVaultCsrOptions.Rsa ? null : chosen;
            if (ret.Exportable != true && await input.PromptYesNo(
                "Allow export of the private key? App Service and Application Gateway need this.", false))
            {
                ret.Exportable = true;
            }
            return ret;
        }

        public override IEnumerable<(CommandLineAttribute, object?)> Describe(KeyVaultCsrOptions options)
        {
            foreach (var x in base.Describe(options))
            {
                yield return x;
            }
            yield return (KeyType.Meta, options.KeyType);
            yield return (Exportable.Meta, options.Exportable);
        }
    }
}
