using PKISharp.WACS.Configuration;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    /// <summary>
    /// HTTP validation through REST endpoints on the server
    /// </summary>
    internal sealed class RestOptionsFactory(ArgumentsInputService arguments, ISettings settings, ILogService log) : PluginOptionsFactory<RestOptions>
    {
        private ArgumentResult<ProtectedString?> SecurityToken => arguments
            .GetProtectedString<RestArguments>(a => a.SecurityToken)
            .Required();

        private ArgumentResult<bool?> UseHttps => arguments
            .GetBool<RestArguments>(a => a.UseHttps)
            .WithDefault(false)
            .Required();

        public override async Task<RestOptions?> Aquire(IInputService inputService, RunLevel runLevel)
        {
            return new RestOptions()
            {
                SecurityToken = await SecurityToken.Interactive(inputService).WithLabel("Security token").GetValue(),
                UseHttps = await UseHttps.WithDefault(true).Interactive(inputService).WithLabel("Use HTTPS").GetValue(),
            };
        }

        public override async Task<RestOptions?> Default()
        {
            var ret = new RestOptions()
            {
                SecurityToken = await SecurityToken.GetValue(),
                UseHttps = await UseHttps.GetValue(),
            };
            if (!Rest.TransportAccepted(ret.SecurityToken?.Value, ret.UseHttps, false))
            {
                if (!settings.Validation.AllowInsecureTransport)
                {
                    log.Error("The REST security token is only sent over HTTPS. Add --rest-usehttps, or set Validation.AllowInsecureTransport to send it over HTTP.");
                    return null;
                }
                log.Warning("The REST security token will be sent over HTTP because Validation.AllowInsecureTransport is enabled.");
            }
            return ret;
        }

        public override IEnumerable<(CommandLineAttribute, object?)> Describe(RestOptions options)
        {
            yield return (SecurityToken.Meta, options.SecurityToken);
            yield return (UseHttps.Meta, options.UseHttps);
        }
    }

}
