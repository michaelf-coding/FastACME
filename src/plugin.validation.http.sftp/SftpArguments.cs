using PKISharp.WACS.Configuration;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    public class SftpArguments : HttpValidationArguments, INetworkCredentialArguments
    {
        [CommandLine(Description = "Username for remote server")]
        public string? UserName { get; set; }

        [CommandLine(Description = "Password for remote server", Secret = true)]
        public string? Password { get; set; }

        [CommandLine(Name = "sftp-hostkey", Description = "SHA-256 fingerprint (Base64, as shown by ssh-keygen -l) of the SSH host key of the server. When not set, the key presented on the first successful connection is stored and required from then on.")]
        public string? HostKeyFingerprint { get; set; }
    }
}
