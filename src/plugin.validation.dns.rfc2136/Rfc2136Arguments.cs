using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    public sealed class Rfc2136Arguments : BaseArguments
    {
        [CommandLine(Description = "DNS server host/ip")]
        public string? ServerHost { get; set; }

        [CommandLine(Description = "DNS server port")]
        public int? ServerPort { get; set; }

        [CommandLine(Description = "TSIG key name")]
        public string? TsigKeyName { get; set; }

        [CommandLine(Description = "TSIG key secret (Base64 encoded)", Secret = true)]
        public string? TsigKeySecret { get; set; }

        [CommandLine(Description = "TSIG key algorithm: Sha256 (default), Sha384 or Sha512. The truncated variants Sha256_128, Sha384_192 and Sha512_256 are also supported.")]
        public string? TsigKeyAlgorithm { get; set; }
    }
}