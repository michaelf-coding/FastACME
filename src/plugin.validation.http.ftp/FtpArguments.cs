using PKISharp.WACS.Configuration;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    public class FtpArguments : HttpValidationArguments, INetworkCredentialArguments
    {
        [CommandLine(Description = "Username for remote server")]
        public string? UserName { get; set; }

        [CommandLine(Description = "Password for remote server", Secret = true)]
        public string? Password { get; set; }

        [CommandLine(Name = "ftp-thumbprint", Description = "SHA-256 thumbprint of the FTPS server certificate. A certificate with this thumbprint is accepted even when it does not pass standard validation, for example because it is self-signed.")]
        public string? ServerCertificateThumbprint { get; set; }
    }
}
