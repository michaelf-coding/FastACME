using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    internal class FtpOptionsFactory(ILogService log, Target target, ArgumentsInputService arguments) : HttpValidationOptionsFactory<FtpOptions, FtpArguments>(arguments, target)
    {
        private ArgumentResult<string?> Thumbprint => _arguments.
            GetString<FtpArguments>(x => x.ServerCertificateThumbprint).
            Validate(x => Task.FromResult(FtpClient.NormalizeThumbprint(x) != null), "expected a SHA-256 thumbprint of 64 hexadecimal characters");

        public override bool PathIsValid(string path)
        {
            try
            {
                var uri = new Uri(path);
                return uri.Scheme == "ftp" || uri.Scheme == "ftps";
            }
            catch (Exception ex)
            {
                log.Error(ex, "Invalid path");
                return false;
            }
        }

        public override string[] WebrootHint(bool allowEmpty)
        {
            return [
                "FTP path",
                "Example, ftp://domain.com:21/site/wwwroot/",
                "Example, ftps://domain.com:990/site/wwwroot/"
            ];
        }

        public override async Task<FtpOptions?> Default()
        {
            return new FtpOptions(await BaseDefault())
            {
                Credential = await NetworkCredentialOptions.Create<FtpArguments>(_arguments),
                ServerCertificateThumbprint = FtpClient.NormalizeThumbprint(await Thumbprint.GetValue())
            };
        }

        public override async Task<FtpOptions?> Aquire(IInputService inputService, RunLevel runLevel)
        {
            var baseOptions = await BaseAquire(inputService);
            return new FtpOptions(baseOptions)
            {
                Credential = await NetworkCredentialOptions.Create<FtpArguments>(_arguments, inputService, "FTP(S) server"),
                ServerCertificateThumbprint = FtpClient.NormalizeThumbprint(await Thumbprint.
                    Interactive(inputService).
                    WithLabel("Server certificate thumbprint").
                    WithDescription("SHA-256 thumbprint of a server certificate to accept when it does not pass standard validation. Leave empty to only accept certificates that pass standard validation.").
                    GetValue())
            };
        }

        public override IEnumerable<(CommandLineAttribute, object?)> Describe(FtpOptions options)
        {
            foreach (var x in base.Describe(options))
            {
                yield return x;
            }
            if (options.Credential != null)
            {
                foreach (var x in options.Credential.Describe<FtpArguments>(_arguments))
                {
                    yield return x;
                }
            }
            if (!string.IsNullOrWhiteSpace(options.ServerCertificateThumbprint))
            {
                yield return (Thumbprint.Meta, options.ServerCertificateThumbprint);
            }
        }
    }
}
