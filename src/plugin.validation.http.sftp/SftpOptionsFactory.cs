using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    /// <summary>
    /// Sftp validation
    /// </summary>
    internal class SftpOptionsFactory(ILogService log, ISettings settings, Target target, ArgumentsInputService arguments) : HttpValidationOptionsFactory<SftpOptions, SftpArguments>(arguments, target)
    {
        /// <summary>
        /// Reads the fingerprint of the host key without logging in. Replaceable for unit tests.
        /// </summary>
        internal Func<Uri, string, ILogService, string?> ReadHostKey { get; init; } = SshFtpClient.ReadHostKeyFingerprint;

        private ArgumentResult<string?> HostKey => _arguments.
            GetString<SftpArguments>(x => x.HostKeyFingerprint).
            Validate(x => Task.FromResult(SshFtpClient.NormalizeFingerprint(x) != null), "expected a Base64 SHA-256 fingerprint");

        public override bool PathIsValid(string path) => path.StartsWith("sftp://");

        public override string[] WebrootHint(bool allowEmpty)
        {
            return [
                "SFTP path",
                "Example, sftp://domain.com:22/site/wwwroot/",
            ];
        }

        public override async Task<SftpOptions?> Default()
        {
            var ret = new SftpOptions(await BaseDefault())
            {
                Credential = await NetworkCredentialOptions.Create<SftpArguments>(_arguments),
                HostKeyFingerprint = SshFtpClient.NormalizeFingerprint(await HostKey.GetValue())
            };
            if (ret.HostKeyFingerprint != null)
            {
                return ret;
            }
            if (settings.Validation.RequirePinnedHostKey)
            {
                log.Error(Sftp.HostKeyRequired);
                return null;
            }
            if (!string.IsNullOrWhiteSpace(ret.Path))
            {
                // Nobody can confirm the key, but the first login already requires it
                var uri = SshFtpClient.CreateUri(ret.Path);
                ret.HostKeyFingerprint = ReadHostKey(uri, ret.Credential?.UserName ?? "", log);
                if (ret.HostKeyFingerprint == null)
                {
                    log.Warning("The host key will be stored on the first successful connection.");
                }
                else
                {
                    log.Warning("Stored SSH host key SHA256:{fingerprint} of {host}. Compare it with the server, or provide the expected key with --sftp-hostkey.", ret.HostKeyFingerprint, uri.Host);
                }
            }
            return ret;
        }

        public override async Task<SftpOptions?> Aquire(IInputService inputService, RunLevel runLevel)
        {
            var ret = new SftpOptions(await BaseAquire(inputService))
            {
                Credential = await NetworkCredentialOptions.Create<SftpArguments>(_arguments, inputService, "SFTP server"),
                HostKeyFingerprint = SshFtpClient.NormalizeFingerprint(await HostKey.GetValue())
            };
            if (ret.HostKeyFingerprint == null && !string.IsNullOrWhiteSpace(ret.Path))
            {
                Uri uri;
                try
                {
                    uri = SshFtpClient.CreateUri(ret.Path);
                }
                catch (Exception ex)
                {
                    log.Error(ex, "Invalid path");
                    return null;
                }
                var fingerprint = ReadHostKey(uri, ret.Credential?.UserName ?? "", log);
                if (fingerprint == null && settings.Validation.RequirePinnedHostKey)
                {
                    log.Error(Sftp.HostKeyRequired);
                    return null;
                }
                if (fingerprint == null)
                {
                    log.Warning("The host key will be stored on the first successful connection.");
                }
                else
                {
                    inputService.CreateSpace();
                    inputService.Show("Host", $"{uri.Host}:{uri.Port}");
                    inputService.Show("Host key", $"SHA256:{fingerprint}");
                    if (!await inputService.PromptYesNo("Trust this host key?", false))
                    {
                        log.Warning("Host key not confirmed, compare the fingerprint with the server or provide it with --sftp-hostkey.");
                        return null;
                    }
                    ret.HostKeyFingerprint = fingerprint;
                }
            }
            return ret;
        }

        public override IEnumerable<(CommandLineAttribute, object?)> Describe(SftpOptions options)
        {
            foreach (var x in base.Describe(options))
            {
                yield return x;
            }
            if (options.Credential != null)
            {
                foreach (var x in options.Credential.Describe<SftpArguments>(_arguments))
                {
                    yield return x;
                }
            }
            if (!string.IsNullOrWhiteSpace(options.HostKeyFingerprint))
            {
                yield return (HostKey.Meta, options.HostKeyFingerprint);
            }
        }
    }
}