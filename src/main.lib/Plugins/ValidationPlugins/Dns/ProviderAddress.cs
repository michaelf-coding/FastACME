using PKISharp.WACS.Services;
using System;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Base address of a DNS provider that replaces the default of a plugin. Every request to
    /// it carries the credential of the account, so it has to be an HTTPS address unless
    /// Validation.AllowInsecureTransport is set.
    /// </summary>
    public static class ProviderAddress
    {
        private const string Requirement = "expected an address that starts with https://. Set Validation.AllowInsecureTransport to use http://";

        /// <summary>
        /// Validate the address when the options are created
        /// </summary>
        public static ArgumentResult<string?> ProviderAddressOnly(this ArgumentResult<string?> argument, ISettings settings) =>
            argument.Validate(address => Task.FromResult(IsAccepted(address, settings, out _)), Requirement);

        /// <summary>
        /// Validate the address from existing options before a client is created
        /// </summary>
        /// <param name="address">Address from the options</param>
        /// <param name="argument">Name of the command line argument that sets it</param>
        /// <returns>The address, or null to use the default of the plugin</returns>
        public static string? Require(string? address, string argument, ISettings settings, ILogService log)
        {
            if (string.IsNullOrWhiteSpace(address))
            {
                return null;
            }
            if (!IsAccepted(address, settings, out var insecure))
            {
                throw new InvalidOperationException($"Invalid --{argument} in the validation settings: {Requirement}.");
            }
            if (insecure)
            {
                log.Warning("The provider address set with --{argument} uses HTTP because Validation.AllowInsecureTransport is enabled.", argument);
            }
            return address;
        }

        private static bool IsAccepted(string? address, ISettings settings, out bool insecure)
        {
            insecure = false;
            if (string.IsNullOrWhiteSpace(address))
            {
                return true;
            }
            if (!Uri.TryCreate(address, UriKind.Absolute, out var uri))
            {
                return false;
            }
            insecure = uri.Scheme == Uri.UriSchemeHttp;
            return uri.Scheme == Uri.UriSchemeHttps || (insecure && settings.Validation.AllowInsecureTransport);
        }
    }
}
