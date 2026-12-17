// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    internal class AcmeOptionsFactory(
        Target target,
        LookupClientProvider dnsClient,
        ILogService log,
        ISettings settings,
        IProxyService proxy,
        SecretServiceManager secretService,
        ArgumentsInputService arguments,
        ProtectedStringFactory protection) : PluginOptionsFactory<AcmeOptions>
    {
        private ArgumentResult<string?> Endpoint => arguments.
            GetString<AcmeArguments>(x => x.AcmeDnsServer).
            Validate(x => Task.FromResult(AcmeOptions.TryEndpoint(x, out _)), AcmeOptions.InvalidEndpoint).
            Required();

        private async Task<AcmeOptions> Options(IInputService? input = null)
        {
            var endpoint = input == null ? Endpoint : Endpoint.Interactive(input);
            var uri = new Uri((await endpoint.GetValue())!);
            NetworkCredentialOptions? credential = await NetworkCredentialOptions.Create<AcmeArguments>(arguments);
            if (string.IsNullOrEmpty(credential.UserName) && credential.Password == null)
            {
                credential = input != null && uri.UserInfo.Length == 0 &&
                    await input.PromptYesNo("Use Basic Authentication for the acme-dns server?", false)
                    ? await NetworkCredentialOptions.Create<AcmeArguments>(arguments, input, "acme-dns server")
                    : null;
            }
            return new AcmeOptions { BaseUri = uri.AbsoluteUri, Credential = credential }.Normalize(protection);
        }

        public override async Task<AcmeOptions?> Aquire(IInputService input, RunLevel runLevel)
        {
            var ret = await Options(input);
            var acmeDnsClient = new AcmeDnsClient(dnsClient, proxy, log, settings, input, ret, secretService, protection);
            var identifiers = target.Parts.SelectMany(x => x.Identifiers).Distinct();
            foreach (var identifier in identifiers)
            {
                var registrationResult = await acmeDnsClient.EnsureRegistration(identifier.Value.Replace("*.", ""), true);
                if (!registrationResult)
                {
                    return null;
                }
            }
            return ret;
        }

        public override async Task<AcmeOptions?> Default()
        {
            var ret = await Options();
            var acmeDnsClient = new AcmeDnsClient(dnsClient, proxy, log, settings, null, ret, secretService, protection);
            var identifiers = target.Parts.SelectMany(x => x.Identifiers).Distinct();
            var valid = true;
            foreach (var identifier in identifiers)
            {
                if (!await acmeDnsClient.EnsureRegistration(identifier.Value.Replace("*.", ""), false))
                {
                    log.Warning("No (valid) acme-dns registration could be found for {identifier}.", identifier);
                    valid = false;
                }
            }
            if (!valid)
            {
                log.Warning($"Creating this renewal might fail because the acme-dns configuration for one or more identifiers looks unhealthy.");
            }
            return ret;
        }

        public override IEnumerable<(CommandLineAttribute, object?)> Describe(AcmeOptions options)
        {
            options = options.Normalize(protection, requireHttps: false);
            yield return (Endpoint.Meta, options.BaseUri);
            if (options.Credential != null)
            {
                foreach (var item in options.Credential.Describe<AcmeArguments>(arguments))
                {
                    yield return item;
                }
            }
        }
    }
}
