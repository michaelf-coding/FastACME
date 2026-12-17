// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    internal class GodaddyOptionsFactory(ArgumentsInputService arguments) : PluginOptionsFactory<GodaddyOptions>
    {
        private ArgumentResult<ProtectedString?> Token => arguments.GetProtectedString<GodaddyArguments>(a => a.GodaddyToken);
        private ArgumentResult<ProtectedString?> ApiKey => arguments.GetProtectedString<GodaddyArguments>(a => a.ApiKey);
        private ArgumentResult<ProtectedString?> ApiSecret => arguments.GetProtectedString<GodaddyArguments>(a => a.ApiSecret);

        public override Task<GodaddyOptions?> Aquire(IInputService input, RunLevel runLevel) => ReadOptions(input);

        public override Task<GodaddyOptions?> Default() => ReadOptions(null);

        private async Task<GodaddyOptions?> ReadOptions(IInputService? input)
        {
            var token = await Token.GetValue();
            var legacy = await ApiKey.GetValue() is not null || await ApiSecret.GetValue() is not null;
            if (token is not null && legacy)
            {
                throw new ArgumentException("Specify either --godaddytoken or the legacy GoDaddy API key and secret");
            }
            if (token is not null || (!legacy && input != null &&
                await input.PromptYesNo("Use a GoDaddy personal access token for automatic TXT cleanup?", true)))
            {
                return new GodaddyOptions { Token = input == null ? token : await Token.Required().Interactive(input).GetValue() };
            }

            return new GodaddyOptions
            {
                ApiKey = await (input == null ? ApiKey : ApiKey.Interactive(input)).Required().GetValue(),
                ApiSecret = await (input == null ? ApiSecret : ApiSecret.Interactive(input)).Required().GetValue()
            };
        }

        public override IEnumerable<(CommandLineAttribute, object?)> Describe(GodaddyOptions options)
        {
            yield return (Token.Meta, options.Token);
            yield return (ApiKey.Meta, options.ApiKey);
            yield return (ApiSecret.Meta, options.ApiSecret);
        }
    }
}
